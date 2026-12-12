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

async function handleAuthorize(request: Request, env: Env): Promise<Response> {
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

const authorization = new OAuthAuthorizationServer<Env>({
  issuer: ORIGIN,
  resources: Object.keys(services).map(path => `${ORIGIN}/${path}`),
  legacyGrantResource: `${ORIGIN}/gurkerl`,
  authorizeEndpoint: '/authorize',
  tokenEndpoint: '/oauth/token',
  clientRegistrationEndpoint: '/register',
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

const routes = new Map<string, OAuthResourceServer<Env>>()
for (const [path, service] of Object.entries(services)) {
  const server = new OAuthResourceServer<Env>({
    resourceMetadata: {
      resource: `${ORIGIN}/${path}`,
      authorization_servers: [ORIGIN],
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
  routes.set(`/${path}`, server)
  routes.set(`/.well-known/oauth-protected-resource/${path}`, server)
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext) {
    const {pathname} = new URL(request.url)
    const server = routes.get(pathname)
    if (server) return server.fetch(request, env, ctx)
    if (pathname === '/') {
      return new Response('<!doctype html><title>mcp.dmit.ro</title>', {
        headers: {'Content-Type': 'text/html; charset=utf-8'},
      })
    }
    if (pathname === '/gurkerl.png') {
      const res = await fetch(
        'https://www.gurkerl.at/favicon/at/apple-touch-icon.png',
      )
      const headers = new Headers({
        'Content-Type': res.headers.get('content-type') ?? 'image/png',
      })
      if (res.ok) headers.set('Cache-Control', 'public, max-age=86400')
      return new Response(res.body, {status: res.status, headers})
    }
    if (pathname === '/authorize') return handleAuthorize(request, env)
    return authorization.fetch(request, env, ctx)
  },
}
