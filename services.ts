import {proxyGurkerl} from '#gurkerl'
import {proxyRemote} from '#proxy'
import {proxyShop} from '#shop'

export interface ServiceEnv {
  OAUTH_KV: KVNamespace
  NOMADS_USERNAME?: string
  NOMADS_KEY?: string
  GITHUB_MCP_TOKEN?: string
  RELAY_URL?: string
  RELAY_SERVICE_ACCOUNT?: string
}

interface Service {
  kv: 'OAUTH_KV' | 'GITHUB_OAUTH_KV' | 'NOMADS_OAUTH_KV' | 'SHOP_OAUTH_KV'
  name: string
  icon: string
  fetch(request: Request, env: ServiceEnv): Promise<Response> | Response
}

export const services = {
  gurkerl: {
    kv: 'OAUTH_KV',
    name: 'Gurkerl',
    icon: 'https://www.gurkerl.at/favicon/at/apple-touch-icon.png',
    fetch: (request, env) => proxyGurkerl(request, env.OAUTH_KV),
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
