import {proxyGurkerl} from '#gurkerl'
import {proxyRemote} from '#proxy'
import {proxyShop} from '#shop'

export interface ServiceEnv {
  OAUTH_KV: KVNamespace
  NOMADS_USERNAME?: string
  NOMADS_KEY?: string
  GITHUB_MCP_TOKEN?: string
}

interface Service {
  name: string
  fetch(request: Request, env: ServiceEnv): Promise<Response> | Response
}

export const services = {
  gurkerl: {
    name: 'Gurkerl',
    fetch: (request, env) => proxyGurkerl(request, env.OAUTH_KV),
  },
  github: {
    name: 'GitHub',
    fetch: (request, env) =>
      env.GITHUB_MCP_TOKEN
        ? proxyRemote(request, 'https://api.githubcopilot.com/mcp/', {
            authorization: `Bearer ${env.GITHUB_MCP_TOKEN}`,
            'X-MCP-Readonly': 'true',
          })
        : new Response('GitHub is not configured', {status: 503}),
  },
  nomads: {
    name: 'Nomads.com',
    fetch: (request, env) =>
      env.NOMADS_USERNAME && env.NOMADS_KEY
        ? proxyRemote(request, 'https://nomads.com/mcp', {
            authorization: `Bearer ${env.NOMADS_USERNAME}:${env.NOMADS_KEY}`,
          })
        : new Response('Nomads.com is not configured', {status: 503}),
  },
  shop: {name: 'Shop', fetch: proxyShop},
} satisfies Record<string, Service>
