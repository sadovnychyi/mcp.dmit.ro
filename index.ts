import {
  AuthorizationError,
  CimdFetchError,
  insufficientScope,
  type OAuthHelpers,
  OAuthProvider,
  type OAuthResourceContext,
} from '@cloudflare/workers-oauth-provider'
import {verifyAccessJwt} from '#access'
import {proxyGurkerl} from '#gurkerl'

interface Env {
  OAUTH_KV: KVNamespace
  OAUTH_PROVIDER: OAuthHelpers
  CF_ACCESS_TEAM: string
  CF_ACCESS_AUD: string
}

const ORIGIN = 'https://mcp.dmit.ro'
const SCOPES = ['mcp:tools', 'offline_access']
const REQUIRED_SCOPES = ['mcp:tools']
const FAVICON_URL = 'https://www.gurkerl.at/favicon.ico'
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
    const authRequest = await env.OAUTH_PROVIDER.parseAuthRequest(request)
    if (!isAllowedRedirectUri(authRequest.redirectUri)) {
      return new Response('Redirect URI host is not allowed', {status: 403})
    }
    const requested = authRequest.scope.filter(s => SCOPES.includes(s))
    const scope = requested.length > 0 ? requested : REQUIRED_SCOPES
    const {redirectTo} = await env.OAUTH_PROVIDER.completeAuthorization({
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

export default new OAuthProvider<Env>({
  apiRoute: '/gurkerl',
  apiHandler: {
    fetch(request, env, ctx) {
      const {auth} = ctx as OAuthResourceContext<unknown>
      if (!auth.scope.includes('mcp:tools')) {
        return insufficientScope(auth, REQUIRED_SCOPES)
      }
      return proxyGurkerl(request, env.OAUTH_KV)
    },
  },
  defaultHandler: {
    async fetch(request, env) {
      const {pathname} = new URL(request.url)
      if (pathname === '/') {
        return new Response(
          '<!doctype html><link rel="icon" href="/favicon.ico"><title>mcp.dmit.ro</title>',
          {headers: {'Content-Type': 'text/html; charset=utf-8'}},
        )
      }
      if (pathname === '/favicon.ico') {
        const res = await fetch(FAVICON_URL)
        const headers = new Headers({
          'Content-Type': res.headers.get('content-type') ?? 'image/x-icon',
        })
        if (res.ok) headers.set('Cache-Control', 'public, max-age=86400')
        return new Response(res.body, {status: res.status, headers})
      }
      if (pathname === '/authorize') return handleAuthorize(request, env)
      return new Response('Not Found', {status: 404})
    },
  },
  authorizeEndpoint: '/authorize',
  tokenEndpoint: '/oauth/token',
  clientRegistrationEndpoint: '/register',
  scopesSupported: SCOPES,
  requiredScopes: REQUIRED_SCOPES,
  clientIdMetadataDocumentEnabled: true,
  refreshTokenIdleTTL: 30 * 24 * 3600,
  resourceMetadata: {
    resource: `${ORIGIN}/gurkerl`,
    authorization_servers: [ORIGIN],
    resource_name: 'Gurkerl MCP',
  },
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
