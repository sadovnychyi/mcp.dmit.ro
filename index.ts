import {
  AuthorizationError,
  CimdFetchError,
  insufficientScope,
  OAuthAuthorizationServer,
  OAuthResourceServer,
} from '@cloudflare/workers-oauth-provider'
import {verifyAccessJwt} from '#access'
import {type ServiceEnv, services} from '#services'

interface Env extends ServiceEnv {
  GITHUB_OAUTH_KV: KVNamespace
  NOMADS_OAUTH_KV: KVNamespace
  SHOP_OAUTH_KV: KVNamespace
  CF_ACCESS_TEAM: string
  CF_ACCESS_AUD: string
}

const ORIGIN = 'https://mcp.dmit.ro'
const SCOPES = ['mcp:tools', 'offline_access']
const REQUIRED_SCOPES = ['mcp:tools']
const ALLOWED_REDIRECT_HOSTS = new Set([
  'oauth-redirect.googleusercontent.com',
  'oauth-redirect-sandbox.googleusercontent.com',
  'oauth-redirect-test.googleusercontent.com',
])

function isAllowedRedirectUri(uri: string): boolean {
  try {
    const parsed = new URL(uri)
    return (
      parsed.protocol === 'https:' &&
      ALLOWED_REDIRECT_HOSTS.has(parsed.hostname)
    )
  } catch {
    return false
  }
}

async function handleAuthorize(
  request: Request,
  env: Env,
  authorization: OAuthAuthorizationServer<Env>,
): Promise<Response> {
  if (!env.CF_ACCESS_TEAM || !env.CF_ACCESS_AUD) {
    throw new Error('CF_ACCESS_TEAM and CF_ACCESS_AUD must be set')
  }

  const assertion = request.headers.get('cf-access-jwt-assertion')
  const user = assertion
    ? await verifyAccessJwt(assertion, env.CF_ACCESS_TEAM, env.CF_ACCESS_AUD)
    : null
  if (!user) return new Response('Unauthorized', {status: 401})

  try {
    const oauth = authorization.getOAuthApi(env)
    const authRequest = await oauth.parseAuthRequest(request)
    if (!isAllowedRedirectUri(authRequest.redirectUri)) {
      return new Response('Redirect URI host is not allowed', {status: 403})
    }
    const requested = authRequest.scope.filter(s => SCOPES.includes(s))
    const scope = requested.length > 0 ? requested : REQUIRED_SCOPES
    const {redirectTo} = await oauth.completeAuthorization({
      request: authRequest,
      userId: encodeURIComponent(user.sub),
      metadata: {email: user.email},
      scope,
      props: {},
    })
    return Response.redirect(redirectTo, 302)
  } catch (error) {
    if (error instanceof AuthorizationError) {
      return error.redirectTo
        ? Response.redirect(error.redirectTo, 302)
        : new Response(error.description, {status: 400})
    }
    if (error instanceof CimdFetchError) {
      return new Response('Client metadata could not be verified.', {
        status: 400,
      })
    }
    throw error
  }
}

const discovery = '/.well-known/oauth-authorization-server'
const routes = new Map<
  string,
  (request: Request, env: Env, ctx: ExecutionContext) => Promise<Response>
>()

for (const [name, service] of Object.entries(services)) {
  const issuer = `https://${name}.mcp.dmit.ro`
  const resource = `${issuer}/`
  // Cloudflare Access protects /authorize and its descendants on this host.
  const authorizeEndpoint = `${ORIGIN}/authorize/${name}`
  const tokenEndpoint = `${issuer}/oauth/token`
  const clientRegistrationEndpoint = `${issuer}/register`
  const authorization = new OAuthAuthorizationServer<Env>({
    issuer,
    resources: [resource],
    authorizeEndpoint,
    tokenEndpoint,
    clientRegistrationEndpoint,
    scopesSupported: SCOPES,
    clientIdMetadataDocumentEnabled: true,
    refreshTokenIdleTTL: 30 * 24 * 3600,
    clientRegistrationCallback: ({clientMetadata}) => {
      const uris = clientMetadata.redirect_uris
      if (
        !Array.isArray(uris) ||
        uris.length === 0 ||
        !uris.every(u => typeof u === 'string' && isAllowedRedirectUri(u))
      ) {
        return {
          code: 'invalid_redirect_uri',
          description: 'Redirect URI host is not allowed.',
        }
      }
    },
  })

  const server = new OAuthResourceServer<Env>({
    resourceMetadata: {
      resource,
      authorization_servers: [issuer],
      resource_name: `${service.name} MCP`,
    },
    requiredScopes: REQUIRED_SCOPES,
    validateToken: env => (resource, token) =>
      authorization.validateToken(resource, token, env),
    handler: {
      fetch(request, env, {auth}) {
        if (!auth.scope.includes('mcp:tools'))
          return insufficientScope(auth, REQUIRED_SCOPES)
        return service.fetch(request, env)
      },
    },
  })

  const scoped = (env: Env): Env => ({...env, OAUTH_KV: env[service.kv]})
  const mcp = (req: Request, env: Env, ctx: ExecutionContext) =>
    server.fetch(req, scoped(env), ctx)
  const oauth = (req: Request, env: Env, ctx: ExecutionContext) =>
    authorization.fetch(req, scoped(env), ctx)
  routes.set(resource, async (req, env, ctx) => {
    // Gemini probes with HEAD. Browser and crawler GETs can discover the icon.
    const accept = req.headers.get('accept')?.toLowerCase() ?? ''
    if (
      req.method === 'GET' &&
      !req.headers.has('authorization') &&
      !req.headers.has('mcp-protocol-version') &&
      !accept.includes('text/event-stream') &&
      !accept.includes('application/json') &&
      (accept.includes('text/html') || accept === '*/*')
    ) {
      const title = `${service.name} MCP`
      return new Response(
        `<!doctype html>
<meta charset="utf-8">
<title>${title}</title>
<link rel="icon" type="image/png" href="/favicon.ico">
<link rel="apple-touch-icon" href="/favicon.ico">
<h1>${title}</h1>`,
        {
          headers: {
            'Content-Type': 'text/html; charset=utf-8',
            Vary: 'Accept, Authorization, MCP-Protocol-Version',
          },
        },
      )
    }
    return mcp(req, env, ctx)
  })
  routes.set(`${issuer}/favicon.ico`, async req => {
    if (req.method !== 'GET' && req.method !== 'HEAD')
      return new Response(null, {status: 405})
    const icon = await fetch(service.icon, {
      method: req.method,
      redirect: 'error',
    })
    if (!icon.ok || !icon.headers.get('content-type')?.startsWith('image/png'))
      return new Response(null, {status: 502})
    return new Response(req.method === 'HEAD' ? null : icon.body, {
      headers: {
        'Content-Type': 'image/png',
        'Cache-Control': 'public, max-age=86400',
      },
    })
  })
  routes.set(`${issuer}/.well-known/oauth-protected-resource`, mcp)
  routes.set(authorizeEndpoint, (req, env) =>
    handleAuthorize(req, scoped(env), authorization),
  )
  routes.set(tokenEndpoint, oauth)
  routes.set(clientRegistrationEndpoint, oauth)
  routes.set(issuer + discovery, oauth)
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext) {
    const url = new URL(request.url)
    const {origin, pathname} = url
    if (
      url.protocol === 'http:' &&
      (request.method === 'GET' || request.method === 'HEAD') &&
      (pathname === '/' || pathname === '/favicon.ico') &&
      routes.has(`https://${url.host}/`)
    ) {
      return Response.redirect(`https://${url.host}${pathname}`, 301)
    }
    const route = routes.get(origin + pathname)
    if (route) return route(request, env, ctx)
    if (origin === ORIGIN && pathname === '/') {
      return new Response('<!doctype html><title>mcp.dmit.ro</title>', {
        headers: {'Content-Type': 'text/html; charset=utf-8'},
      })
    }
    return new Response(null, {status: 404})
  },
}
