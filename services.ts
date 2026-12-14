import {
  DEFAULT_GUAVA_SCOPES,
  finishGuavaAuth,
  type GuavaConfig,
  proxyGuava,
  startGuavaAuth,
} from '#guava'
import {proxyGurkerl} from '#gurkerl'
import {proxyMatrix} from '#matrix'
import {proxyRemote} from '#proxy'
import {proxyShop} from '#shop'
import type {OAuthTokenStore} from '#tokens'

export interface ServiceEnv {
  OAUTH_KV: KVNamespace
  OAUTH_TOKENS?: DurableObjectNamespace<OAuthTokenStore>
  GUAVA_API_URL?: string
  GUAVA_CLIENT_ID?: string
  GUAVA_CLIENT_SECRET?: string
  GUAVA_SCOPES?: string
  NOMADS_USERNAME?: string
  NOMADS_KEY?: string
  GITHUB_MCP_TOKEN?: string
  MATRIX_URL?: string
  MATRIX_ACCESS_TOKEN?: string
  MATRIX_CF_ACCESS_CLIENT_ID?: string
  MATRIX_CF_ACCESS_CLIENT_SECRET?: string
  RELAY_URL?: string
  RELAY_SERVICE_ACCOUNT?: string
}

export interface FederatedOAuth {
  authorizePath: string
  callbackPath: string
  start<T>(env: ServiceEnv, authRequest: T): Promise<Response>
  finish<T>(
    request: Request,
    env: ServiceEnv,
  ): Promise<{
    authRequest: T
    userId: string
    props: unknown
    metadata: Record<string, unknown>
  }>
}

interface Service {
  kv:
    | 'OAUTH_KV'
    | 'GITHUB_OAUTH_KV'
    | 'GUAVA_OAUTH_KV'
    | 'MATRIX_OAUTH_KV'
    | 'NOMADS_OAUTH_KV'
    | 'SHOP_OAUTH_KV'
  name: string
  icon: string
  oauth?: FederatedOAuth
  fetch(
    request: Request,
    env: ServiceEnv,
    props?: unknown,
  ): Promise<Response> | Response
}

function guavaConfig(env: ServiceEnv): GuavaConfig | null {
  if (
    !env.GUAVA_API_URL ||
    !env.GUAVA_CLIENT_ID ||
    !env.GUAVA_CLIENT_SECRET ||
    !env.OAUTH_TOKENS
  ) {
    return null
  }
  return {
    apiUrl: env.GUAVA_API_URL.replace(/\/+$/, ''),
    clientId: env.GUAVA_CLIENT_ID,
    clientSecret: env.GUAVA_CLIENT_SECRET,
    scopes: env.GUAVA_SCOPES ?? DEFAULT_GUAVA_SCOPES,
    redirectUri: 'https://guava.mcp.dmit.ro/oauth/callback',
    kv: env.OAUTH_KV,
    tokens: env.OAUTH_TOKENS,
  }
}

export const services = {
  guava: {
    kv: 'GUAVA_OAUTH_KV',
    name: 'Guava',
    icon: 'https://guavahealth.com/apple-touch-icon.png',
    oauth: {
      authorizePath: '/oauth/authorize',
      callbackPath: '/oauth/callback',
      start(env, authRequest) {
        const config = guavaConfig(env)
        if (!config) {
          return Promise.resolve(
            new Response('Guava is not configured', {status: 503}),
          )
        }
        return startGuavaAuth(config, authRequest)
      },
      finish(request, env) {
        const config = guavaConfig(env)
        if (!config) throw new Error('Guava is not configured')
        return finishGuavaAuth(request, config)
      },
    },
    fetch: (request, env, props) => {
      const config = guavaConfig(env)
      return config
        ? proxyGuava(request, config, props)
        : new Response('Guava is not configured', {status: 503})
    },
  },
  gurkerl: {
    kv: 'OAUTH_KV',
    name: 'Gurkerl',
    icon: 'https://www.gurkerl.at/favicon/at/apple-touch-icon.png',
    fetch: (request, env) =>
      env.OAUTH_TOKENS
        ? proxyGurkerl(request, env.OAUTH_TOKENS)
        : new Response('Gurkerl is not configured', {status: 503}),
  },
  github: {
    kv: 'GITHUB_OAUTH_KV',
    name: 'GitHub',
    icon: 'https://github.githubassets.com/assets/GitHub-Mark-ea2971cee799.png',
    fetch: (request, env) =>
      env.GITHUB_MCP_TOKEN
        ? proxyRemote(request, 'https://api.githubcopilot.com/mcp/', {
            authorization: `Bearer ${env.GITHUB_MCP_TOKEN}`,
            'X-MCP-Readonly': 'true',
          })
        : new Response('GitHub is not configured', {status: 503}),
  },
  matrix: {
    kv: 'MATRIX_OAUTH_KV',
    name: 'Matrix',
    icon: 'https://avatars.githubusercontent.com/u/8418310?s=128',
    fetch: (request, env) =>
      env.MATRIX_URL && env.MATRIX_ACCESS_TOKEN
        ? proxyMatrix(request, {
            url: env.MATRIX_URL,
            token: env.MATRIX_ACCESS_TOKEN,
            cfAccessClientId: env.MATRIX_CF_ACCESS_CLIENT_ID,
            cfAccessClientSecret: env.MATRIX_CF_ACCESS_CLIENT_SECRET,
          })
        : new Response('Matrix is not configured', {status: 503}),
  },
  nomads: {
    kv: 'NOMADS_OAUTH_KV',
    name: 'Nomads.com',
    icon: 'https://nomads.com/assets/apple-touch-icon-144x144.png',
    fetch: (request, env) =>
      env.NOMADS_USERNAME && env.NOMADS_KEY
        ? proxyRemote(
            request,
            'https://nomads.com/mcp',
            {authorization: `Bearer ${env.NOMADS_USERNAME}:${env.NOMADS_KEY}`},
            env.RELAY_URL && env.RELAY_SERVICE_ACCOUNT
              ? {url: env.RELAY_URL, serviceAccount: env.RELAY_SERVICE_ACCOUNT}
              : undefined,
          )
        : new Response('Nomads.com is not configured', {status: 503}),
  },
  shop: {
    kv: 'SHOP_OAUTH_KV',
    name: 'Shop',
    icon: 'https://shop.app/icon-128.png',
    fetch: proxyShop,
  },
} satisfies Record<string, Service>
