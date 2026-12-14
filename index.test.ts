import {afterEach, expect, test, vi} from 'vitest'
import {verifyAccessJwt} from '#access'
import {
  finishGuavaAuth,
  type GuavaConfig,
  proxyGuava,
  startGuavaAuth,
} from '#guava'
import {proxyGurkerl} from '#gurkerl'
import worker from '#index'
import {proxyMatrix} from '#matrix'
import {clearRelayTokenCache} from '#relay'
import {services} from '#services'
import {proxyShop} from '#shop'
import {OAuthTokenStore} from '#tokens'

vi.mock('cloudflare:workers', () => ({
  WorkerEntrypoint: class {},
  DurableObject: class {
    ctx: unknown
    env: unknown
    constructor(ctx: unknown, env: unknown) {
      this.ctx = ctx
      this.env = env
    }
  },
}))

const KV_KEY = 'upstream:gurkerl'

afterEach(() => {
  vi.unstubAllGlobals()
  clearRelayTokenCache()
})

function makeKv(initial: Record<string, string> = {}): KVNamespace {
  const store = new Map(Object.entries(initial))
  return {
    get: async (key: string, opts?: string | {type?: string}) => {
      const val = store.get(key) ?? null
      const type = typeof opts === 'string' ? opts : opts?.type
      return val !== null && type === 'json' ? JSON.parse(val) : val
    },
    put: async (key: string, value: string) => {
      store.set(key, value)
    },
    delete: async (key: string) => {
      store.delete(key)
    },
    list: async (opts?: {prefix?: string}) => {
      const prefix = opts?.prefix ?? ''
      const keys = [...store.keys()]
        .filter(name => name.startsWith(prefix))
        .map(name => ({name}))
      return {keys, list_complete: true, cacheStatus: null}
    },
  } as unknown as KVNamespace
}

const b64url = (data: Uint8Array | string) =>
  Buffer.from(data).toString('base64url')

async function makeSignedJwt(
  payload: Record<string, unknown>,
  kid: string,
): Promise<{token: string; jwk: JsonWebKey & {kid: string}}> {
  const {privateKey, publicKey} = await crypto.subtle.generateKey(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify'],
  )
  const jwk = {...(await crypto.subtle.exportKey('jwk', publicKey)), kid}
  const head = b64url(JSON.stringify({alg: 'RS256', kid}))
  const body = b64url(JSON.stringify(payload))
  const sig = await crypto.subtle.sign(
    'RSASSA-PKCS1-v1_5',
    privateKey,
    new TextEncoder().encode(`${head}.${body}`),
  )
  return {token: `${head}.${body}.${b64url(new Uint8Array(sig))}`, jwk}
}

test('verifyAccessJwt accepts valid RS256 token and rejects bad aud/exp/sig', async () => {
  const now = Math.floor(Date.now() / 1000)
  const base = {
    iss: 'https://dmit.cloudflareaccess.com',
    aud: ['aud-123'],
    exp: now + 300,
    email: 'me@dmit.ro',
    sub: 'user-1',
  }

  const good = await makeSignedJwt(base, 'kid-ok')
  const expired = await makeSignedJwt({...base, exp: now - 10}, 'kid-exp')
  vi.stubGlobal('fetch', async () =>
    Response.json({keys: [good.jwk, expired.jwk]}),
  )

  expect(await verifyAccessJwt(good.token, 'dmit', 'aud-123')).toEqual({
    email: 'me@dmit.ro',
    sub: 'user-1',
  })
  expect(await verifyAccessJwt(good.token, 'dmit', 'wrong-aud')).toBeNull()
  expect(
    await verifyAccessJwt(`${good.token.slice(0, -4)}AAAA`, 'dmit', 'aud-123'),
  ).toBeNull()
  expect(
    await verifyAccessJwt('a.b.!!!invalid!!!', 'dmit', 'aud-123'),
  ).toBeNull()
  expect(await verifyAccessJwt(expired.token, 'dmit', 'aud-123')).toBeNull()
})

test('proxyGurkerl attaches bearer token and forwards MCP session headers', async () => {
  const kv = makeKv({
    [KV_KEY]: JSON.stringify({
      client_id: 'cid',
      access_token: 'tok-live',
      refresh_token: 'rt-1',
      expires_at: Date.now() + 3600_000,
    }),
  })
  let seenAuth = ''
  let seenSession = ''

  vi.stubGlobal('fetch', async (_input: unknown, init?: RequestInit) => {
    const hdrs = new Headers(init?.headers)
    seenAuth = hdrs.get('authorization') ?? ''
    seenSession = hdrs.get('mcp-session-id') ?? ''
    return new Response('event: message\ndata: {"ok":true}\n\n', {
      status: 200,
      headers: {
        'content-type': 'text/event-stream',
        'mcp-session-id': 'sess-2',
      },
    })
  })

  const req = new Request('https://gurkerl.mcp.dmit.ro/', {
    method: 'POST',
    headers: {
      authorization: 'Bearer gemini-token',
      'content-type': 'application/json',
      'mcp-session-id': 'sess-1',
    },
    body: JSON.stringify({jsonrpc: '2.0', id: 1, method: 'tools/list'}),
  })

  const res = await proxyGurkerl(req, makeOAuthTokens({}, kv))
  expect(res.status).toBe(200)
  expect(seenAuth).toBe('Bearer tok-live')
  expect(seenSession).toBe('sess-1')
  expect(res.headers.get('mcp-session-id')).toBe('sess-2')
})

test('proxyGurkerl sends undefined body on bodyless DELETE', async () => {
  const kv = makeKv({
    [KV_KEY]: JSON.stringify({
      client_id: 'cid',
      access_token: 'tok-live',
      refresh_token: 'rt-1',
      expires_at: Date.now() + 3600_000,
    }),
  })
  let seenBody: unknown = 'unset'
  vi.stubGlobal('fetch', async (_input: unknown, init?: RequestInit) => {
    seenBody = init?.body
    return new Response(null, {status: 204})
  })

  const req = new Request('https://gurkerl.mcp.dmit.ro/', {
    method: 'DELETE',
    headers: {'mcp-session-id': 'sess-1'},
  })
  const res = await proxyGurkerl(req, makeOAuthTokens({}, kv))
  expect(res.status).toBe(204)
  expect(seenBody).toBeUndefined()
})

test('proxyGurkerl refreshes expired token and coalesces concurrent refreshes', async () => {
  const kv = makeKv({
    [KV_KEY]: JSON.stringify({
      client_id: 'cid',
      access_token: 'tok-old',
      refresh_token: 'rt-old',
      expires_at: Date.now() - 1000,
    }),
  })
  const tokens = makeOAuthTokens({}, kv)
  const calls: string[] = []
  const usedRefreshTokens = new Set<string>()

  vi.stubGlobal('fetch', async (input: unknown, init?: RequestInit) => {
    const url = String(input)
    calls.push(url)
    if (url.includes('/oauth2/token')) {
      const rt =
        new URLSearchParams(String(init?.body ?? '')).get('refresh_token') ?? ''
      if (usedRefreshTokens.has(rt)) {
        return new Response('Refresh token reuse detected', {status: 400})
      }
      usedRefreshTokens.add(rt)
      await new Promise(resolve => setTimeout(resolve, 10))
      return Response.json({
        access_token: 'tok-new',
        refresh_token: 'rt-new',
        expires_in: 28800,
      })
    }
    expect(new Headers(init?.headers).get('authorization')).toBe(
      'Bearer tok-new',
    )
    return Response.json({ok: true})
  })

  const makeReq = (id: number) =>
    new Request('https://gurkerl.mcp.dmit.ro/', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({jsonrpc: '2.0', id, method: 'ping'}),
    })

  const responses = await Promise.all([
    proxyGurkerl(makeReq(1), tokens),
    proxyGurkerl(makeReq(2), tokens),
    proxyGurkerl(makeReq(3), tokens),
  ])
  for (const res of responses) expect(res.status).toBe(200)
  expect(calls.filter(u => u.includes('/oauth2/token'))).toHaveLength(1)
  expect(calls.filter(u => u === 'https://mcp.gurkerl.at/mcp')).toHaveLength(3)

  const saved = await tokens.getByName('gurkerl').getToken({
    tokenUrl: 'https://identity.gurkerl.at/oauth2/token',
    missingMessage: 'missing',
    errorPrefix: 'err',
  })
  expect(saved.access_token).toBe('tok-new')
  expect(saved.refresh_token).toBe('rt-new')

  // Re-uploading a fresh token to KV recovers a revoked DO refresh token.
  await kv.put(
    KV_KEY,
    JSON.stringify({
      client_id: 'cid',
      access_token: 'tok-reseeded',
      refresh_token: 'rt-reseeded',
      expires_at: Date.now() + 3600_000,
    }),
  )
  vi.stubGlobal('fetch', async (input: unknown, init?: RequestInit) => {
    const url = String(input)
    if (url.includes('/oauth2/token')) {
      return new Response('invalid_grant', {status: 400})
    }
    const auth = new Headers(init?.headers).get('authorization')
    if (auth === 'Bearer tok-new') return new Response('expired', {status: 401})
    expect(auth).toBe('Bearer tok-reseeded')
    return Response.json({ok: true})
  })
  const recovered = await proxyGurkerl(makeReq(4), tokens)
  expect(recovered.status).toBe(200)
})

test('proxyGurkerl retries 401 once and returns 502 if retry still 401s', async () => {
  const kv = makeKv({
    [KV_KEY]: JSON.stringify({
      client_id: 'cid',
      access_token: 'tok-revoked',
      refresh_token: 'rt-1',
      expires_at: Date.now() + 3600_000,
    }),
  })
  let mcpAttempts = 0

  vi.stubGlobal('fetch', async (input: unknown, init?: RequestInit) => {
    const url = String(input)
    if (url.includes('/oauth2/token')) {
      return Response.json({access_token: 'tok-fresh', expires_in: 3600})
    }
    mcpAttempts++
    const auth = new Headers(init?.headers).get('authorization')
    if (mcpAttempts === 1) {
      expect(auth).toBe('Bearer tok-revoked')
      return new Response('Unauthorized', {status: 401})
    }
    expect(auth).toBe('Bearer tok-fresh')
    return new Response('Still unauthorized', {status: 401})
  })

  const req = new Request('https://gurkerl.mcp.dmit.ro/', {
    method: 'POST',
    headers: {'content-type': 'application/json'},
    body: JSON.stringify({jsonrpc: '2.0', id: 1, method: 'ping'}),
  })

  const res = await proxyGurkerl(req, makeOAuthTokens({}, kv))
  expect(res.status).toBe(502)
  expect(mcpAttempts).toBe(2)
})

test('Gurkerl advertises its icon in the SSE handshake', async () => {
  const kv = makeKv({
    [KV_KEY]: JSON.stringify({
      access_token: 'live',
      expires_at: Date.now() + 3600_000,
    }),
  })
  const message = {
    jsonrpc: '2.0',
    id: 1,
    result: {serverInfo: {name: 'rohlik_mcp', version: '4.1.4'}},
  }
  vi.stubGlobal(
    'fetch',
    async () =>
      new Response(
        `event: message\r\ndata: ${JSON.stringify(message)}\r\n\r\n`,
        {
          headers: {
            'content-type': 'text/event-stream',
            'mcp-session-id': 'abc',
          },
        },
      ),
  )
  const res = await proxyGurkerl(
    new Request('https://gurkerl.mcp.dmit.ro/', {
      method: 'POST',
      body: JSON.stringify({method: 'initialize'}),
    }),
    makeOAuthTokens({}, kv),
  )
  expect(res.headers.get('mcp-session-id')).toBe('abc')
  const [event, data] = (await res.text()).split('\r\n')
  expect(event).toBe('event: message')
  expect(JSON.parse(data.slice(6)).result.serverInfo).toMatchObject({
    name: 'rohlik_mcp',
    icons: [{src: 'https://gurkerl.mcp.dmit.ro/favicon.ico'}],
  })
})

test('GitHub enforces read-only mode even if the client overrides it', async () => {
  const send = vi.fn(async (_url: string, _init: RequestInit) => new Response())
  vi.stubGlobal('fetch', send)
  await services.github.fetch(
    new Request('https://github.mcp.dmit.ro/', {
      headers: {'X-MCP-Readonly': 'false'},
    }),
    {OAUTH_KV: makeKv(), GITHUB_MCP_TOKEN: 'test-token'},
  )
  const headers = new Headers(send.mock.calls[0][1].headers)
  expect(headers.get('X-MCP-Readonly')).toBe('true')
  expect(headers.get('authorization')).toBe('Bearer test-token')
})

test('Nomads sends the member credentials and strips client headers', async () => {
  const send = vi.fn(
    async (_url: string, _init: RequestInit) =>
      new Response(null, {
        status: 401,
        headers: {'www-authenticate': 'Bearer'},
      }),
  )
  vi.stubGlobal('fetch', send)
  const res = await services.nomads.fetch(
    new Request('https://nomads.mcp.dmit.ro/', {
      method: 'POST',
      body: JSON.stringify({jsonrpc: '2.0', id: 1, method: 'tools/list'}),
      headers: {
        authorization: 'Bearer client',
        cookie: 'secret',
        'mcp-protocol-version': '2025-11-25',
      },
    }),
    {OAUTH_KV: makeKv(), NOMADS_USERNAME: 'tester', NOMADS_KEY: 'key'},
  )
  const [url, init] = send.mock.calls[0]
  expect(url).toBe('https://nomads.com/mcp')
  expect(new Headers(init.headers).get('authorization')).toBe(
    'Bearer tester:key',
  )
  expect(new Headers(init.headers).has('cookie')).toBe(false)
  expect(init.redirect).toBe('error')
  expect(res.status).toBe(502)
  expect(res.headers.has('www-authenticate')).toBe(false)
})

test('Shop adapts discovery and rejects checkout even when called directly', async () => {
  const send = vi.fn(async (_url: string, _init: RequestInit) =>
    Response.json({
      result: {tools: [{name: 'search_catalog'}, {name: 'complete_checkout'}]},
    }),
  )
  vi.stubGlobal('fetch', send)
  const call = (method: string, name?: string) =>
    proxyShop(
      new Request('https://shop.mcp.dmit.ro/', {
        method: 'POST',
        body: JSON.stringify({id: 1, method, params: {name}}),
      }),
    )
  expect(await (await call('initialize')).json()).toMatchObject({
    result: {protocolVersion: '2025-11-25'},
  })
  expect(await (await call('tools/list')).json()).toMatchObject({
    result: {tools: [{name: 'search_catalog'}]},
  })
  expect(
    new Headers(send.mock.calls[0][1].headers).get('MCP-Protocol-Version'),
  ).toBe('2026-07-28')
  expect(
    await (await call('tools/call', 'complete_checkout')).json(),
  ).toMatchObject({error: {code: -32601}})
  expect(send).toHaveBeenCalledTimes(1)
})

function makeOAuthTokens(
  initial: Record<string, unknown> = {},
  oauthKv?: KVNamespace,
): DurableObjectNamespace<OAuthTokenStore> {
  const objects = new Map<string, OAuthTokenStore>()
  const storageByName = new Map<string, Map<string, unknown>>()
  for (const [name, value] of Object.entries(initial)) {
    storageByName.set(name, new Map([['token', value]]))
  }
  const getByName = (name: string) => {
    let instance = objects.get(name)
    if (!instance) {
      let backing = storageByName.get(name)
      if (!backing) {
        backing = new Map()
        storageByName.set(name, backing)
      }
      const store = backing
      const ctx = {
        storage: {
          get: async (key: string) => store.get(key),
          put: async (key: string, value: unknown) => {
            store.set(key, value)
          },
        },
      } as unknown as DurableObjectState
      instance = new OAuthTokenStore(ctx, {OAUTH_KV: oauthKv})
      objects.set(name, instance)
    }
    return instance
  }
  return {getByName} as unknown as DurableObjectNamespace<OAuthTokenStore>
}

function workerEnv() {
  const oauthKv = makeKv()
  return {
    OAUTH_KV: oauthKv,
    OAUTH_TOKENS: makeOAuthTokens({}, oauthKv),
    GITHUB_OAUTH_KV: makeKv(),
    GUAVA_OAUTH_KV: makeKv(),
    MATRIX_OAUTH_KV: makeKv(),
    NOMADS_OAUTH_KV: makeKv(),
    SHOP_OAUTH_KV: makeKv(),
    CF_ACCESS_TEAM: 'team',
    CF_ACCESS_AUD: 'aud',
  }
}

test('Browser visits see a favicon while MCP discovery requires authorization', async () => {
  const url = 'https://nomads.mcp.dmit.ro/'
  const send = (method: string, accept: string) =>
    worker.fetch(
      new Request(url, {method, headers: {accept}}),
      workerEnv(),
      {} as ExecutionContext,
    )
  for (const accept of ['text/html', '*/*']) {
    const page = await send('GET', accept)
    expect(page.status).toBe(200)
    const html = await page.text()
    expect(html).toContain('href="/favicon.ico"')
    expect(html).toContain('<body></body>')
  }
  for (const [method, accept] of [
    ['HEAD', '*/*'],
    ['POST', 'text/html'],
    ['GET', 'text/event-stream, */*'],
    ['GET', 'application/json'],
  ]) {
    const response = await send(method, accept)
    expect(response.status).toBe(401)
    expect(response.headers.get('www-authenticate')).toContain(
      'resource_metadata',
    )
  }
})

test('A crawler can reach the service icon over HTTPS', async () => {
  const send = (url: string) =>
    worker.fetch(new Request(url), workerEnv(), {} as ExecutionContext)
  const redirect = await send('http://shop.mcp.dmit.ro/')
  expect(redirect.headers.get('location')).toBe('https://shop.mcp.dmit.ro/')
  const fetchIcon = vi.fn(
    async () => new Response('icon', {headers: {'content-type': 'image/png'}}),
  )
  vi.stubGlobal('fetch', fetchIcon)
  const response = await send('https://shop.mcp.dmit.ro/favicon.ico')
  expect(response.headers.get('content-type')).toBe('image/png')
  expect(await response.text()).toBe('icon')
  expect(fetchIcon).toHaveBeenCalledWith(services.shop.icon, expect.anything())
})

test('Gemini can discover a distinct OAuth issuer for each service', async () => {
  const env = workerEnv()
  const get = (url: string) =>
    worker.fetch(new Request(url), env, {} as ExecutionContext)
  for (const {kv} of Object.values(services)) vi.spyOn(env[kv], 'put')
  const issuers = new Set<string>()
  for (const path of Object.keys(services)) {
    const resource = `https://${path}.mcp.dmit.ro/`
    const challenge = await get(resource)
    expect(challenge.status).toBe(401)
    const metadata = challenge.headers
      .get('www-authenticate')
      ?.match(/resource_metadata="([^"]+)"/)?.[1]
    if (!metadata) throw new Error('Missing resource metadata')
    const {
      authorization_servers: [issuer],
    } = await (await get(metadata)).json<{authorization_servers: string[]}>()
    expect(issuer).toBe(new URL(resource).origin)
    issuers.add(issuer)
    const doc = await (
      await get(`${issuer}/.well-known/oauth-authorization-server`)
    ).json<{
      issuer: string
      authorization_endpoint: string
      registration_endpoint: string
    }>()
    expect(doc.issuer).toBe(issuer)
    const isFederated = 'oauth' in services[path as keyof typeof services]
    expect((await get(doc.authorization_endpoint)).status).toBe(
      isFederated ? 400 : 401,
    )
    const registration = await worker.fetch(
      new Request(doc.registration_endpoint, {
        method: 'POST',
        headers: {'content-type': 'application/json'},
        body: JSON.stringify({
          redirect_uris: [
            'https://oauth-redirect.googleusercontent.com/r/test',
          ],
          token_endpoint_auth_method: 'none',
        }),
      }),
      env,
      {} as ExecutionContext,
    )
    expect(registration.status).toBe(201)
    for (const [other, service] of Object.entries(services)) {
      expect(env[service.kv].put).toHaveBeenCalledTimes(other === path ? 1 : 0)
    }
    vi.clearAllMocks()
  }
  expect(issuers.size).toBe(Object.keys(services).length)
})

test('Nomads routes through the private Cloud Run relay with cached IAM ID token', async () => {
  const {privateKey} = await crypto.subtle.generateKey(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify'],
  )
  const pkcs8 = Buffer.from(
    await crypto.subtle.exportKey('pkcs8', privateKey),
  ).toString('base64')
  const pemLabel = ['PRIVATE', 'KEY'].join(' ')
  const sa = JSON.stringify({
    client_email: 'relay-invoker@sadovnychyi.iam.gserviceaccount.com',
    private_key: `-----BEGIN ${pemLabel}-----\n${pkcs8}\n-----END ${pemLabel}-----`,
  })

  const send = vi.fn(async (url: string, _init?: RequestInit) => {
    if (url === 'https://oauth2.googleapis.com/token') {
      return Response.json({id_token: 'google-oidc-token'})
    }
    return Response.json({jsonrpc: '2.0', id: 1, result: {tools: []}})
  })
  vi.stubGlobal('fetch', send)

  const env = {
    OAUTH_KV: makeKv(),
    NOMADS_USERNAME: 'tester',
    NOMADS_KEY: 'secret-key',
    RELAY_URL: 'https://relay-abc-uc.a.run.app',
    RELAY_SERVICE_ACCOUNT: sa,
  }
  const makeReq = () =>
    new Request('https://nomads.mcp.dmit.ro/', {
      method: 'POST',
      body: JSON.stringify({jsonrpc: '2.0', id: 1, method: 'tools/list'}),
    })

  const first = await services.nomads.fetch(makeReq(), env)
  const second = await services.nomads.fetch(makeReq(), env)
  expect(first.status).toBe(200)
  expect(second.status).toBe(200)

  // One token exchange + two relayed requests (token is cached).
  expect(send).toHaveBeenCalledTimes(3)
  expect(send.mock.calls[0][0]).toBe('https://oauth2.googleapis.com/token')
  const [relayUrl, relayInit] = send.mock.calls[1]
  expect(relayUrl).toBe('https://relay-abc-uc.a.run.app')
  const hdrs = new Headers(relayInit?.headers)
  expect(hdrs.get('x-serverless-authorization')).toBe(
    'Bearer google-oidc-token',
  )
  expect(hdrs.get('x-target-url')).toBe('https://nomads.com/mcp')
  expect(hdrs.get('authorization')).toBe('Bearer tester:secret-key')
})

test('proxyMatrix lists chats, reads, searches, and sends messages with CF Access headers', async () => {
  const send = vi.fn(async (url: string, init?: RequestInit) => {
    const hdrs = new Headers(init?.headers)
    expect(hdrs.get('authorization')).toBe('Bearer mtx-tok')
    expect(hdrs.get('cf-access-client-id')).toBe('cid')
    expect(hdrs.get('cf-access-client-secret')).toBe('csec')

    if (url.includes('/_matrix/client/v3/account/whoami')) {
      return Response.json({user_id: '@sadovnychyi:outpost.dmit.ro'})
    }
    if (url.includes('/_matrix/client/v3/sync')) {
      return Response.json({
        rooms: {
          join: {
            '!wa1:outpost.dmit.ro': {
              state: {
                events: [
                  {type: 'm.room.name', content: {name: 'Alice'}},
                  {
                    type: 'm.room.member',
                    state_key: '@whatsapp_123:outpost.dmit.ro',
                    content: {membership: 'join', displayname: 'Alice (WA)'},
                  },
                ],
              },
              timeline: {
                events: [
                  {
                    type: 'm.room.message',
                    origin_server_ts: 1700000000000,
                    content: {body: 'See you soon'},
                  },
                ],
              },
            },
            '!fb1:outpost.dmit.ro': {
              state: {
                events: [
                  {type: 'm.room.name', content: {name: 'Alice'}},
                  {type: 'm.bridge', content: {protocol: {id: 'facebookgo'}}},
                ],
              },
              timeline: {events: []},
            },
          },
        },
      })
    }
    if (url.includes('/messages?')) {
      return Response.json({
        chunk: [
          {
            event_id: '$e2',
            type: 'm.room.message',
            sender: '@whatsapp_123:outpost.dmit.ro',
            origin_server_ts: 1700000002000,
            content: {msgtype: 'm.text', body: 'Second'},
          },
          {
            event_id: '$e1',
            type: 'm.room.message',
            sender: '@sadovnychyi:outpost.dmit.ro',
            origin_server_ts: 1700000001000,
            content: {msgtype: 'm.text', body: 'First'},
          },
        ],
        end: 'tok-prev',
      })
    }
    if (url.includes('/joined_members')) {
      return Response.json({
        joined: {
          '@whatsapp_123:outpost.dmit.ro': {display_name: 'Alice'},
          '@sadovnychyi:outpost.dmit.ro': {display_name: 'Dmytro'},
        },
      })
    }
    if (url.includes('/_matrix/client/v3/search')) {
      return Response.json({
        search_categories: {
          room_events: {
            count: 1,
            results: [
              {
                result: {
                  room_id: '!wa1:outpost.dmit.ro',
                  event_id: '$e1',
                  type: 'm.room.message',
                  sender: '@sadovnychyi:outpost.dmit.ro',
                  origin_server_ts: 1700000001000,
                  content: {body: 'First'},
                },
              },
            ],
          },
        },
      })
    }
    if (url.includes('/send/m.room.message/')) {
      expect(init?.method).toBe('PUT')
      expect(JSON.parse(String(init?.body))).toEqual({
        msgtype: 'm.text',
        body: 'On my way',
      })
      return Response.json({event_id: '$sent1'})
    }
    throw new Error(`Unexpected URL: ${url}`)
  })
  vi.stubGlobal('fetch', send)

  const config = {
    url: 'https://matrix.dmit.ro',
    token: 'mtx-tok',
    cfAccessClientId: 'cid',
    cfAccessClientSecret: 'csec',
  }
  const rpc = async (method: string, params?: unknown) => {
    const res = await proxyMatrix(
      new Request('https://matrix.mcp.dmit.ro/', {
        method: 'POST',
        body: JSON.stringify({jsonrpc: '2.0', id: 1, method, params}),
      }),
      config,
    )
    expect(res.status).toBe(200)
    return res.json<{
      result: {
        tools?: {name: string}[]
        content?: {text: string}[]
        isError?: boolean
      }
    }>()
  }

  const list = await rpc('tools/list')
  expect(list.result.tools?.map(t => t.name)).toEqual([
    'list_chats',
    'read_messages',
    'search_messages',
    'send_message',
  ])

  const allChats = JSON.parse(
    (await rpc('tools/call', {name: 'list_chats', arguments: {}})).result
      .content?.[0].text ?? '{}',
  )
  expect(allChats.total).toBe(2)
  expect(allChats.chats.map((c: {room_id: string}) => c.room_id)).toEqual([
    '!wa1:outpost.dmit.ro',
    '!fb1:outpost.dmit.ro',
  ])
  expect(allChats.chats[0].platform).toBe('whatsapp')

  const badPlatform = await rpc('tools/call', {
    name: 'list_chats',
    arguments: {platform: 'facebook'},
  })
  expect(badPlatform.result.isError).toBe(true)

  const chats = JSON.parse(
    (
      await rpc('tools/call', {
        name: 'list_chats',
        arguments: {query: 'alice', platform: 'messenger'},
      })
    ).result.content?.[0].text ?? '{}',
  )
  expect(chats).toEqual({
    total: 1,
    chats: [
      {
        room_id: '!fb1:outpost.dmit.ro',
        name: 'Alice',
        platform: 'messenger',
        last_message_at: null,
        last_message: null,
      },
    ],
  })

  const msgs = JSON.parse(
    (
      await rpc('tools/call', {
        name: 'read_messages',
        arguments: {room_id: '!wa1:outpost.dmit.ro'},
      })
    ).result.content?.[0].text ?? '{}',
  )
  expect(msgs.messages.map((m: {body: string}) => m.body)).toEqual([
    'First',
    'Second',
  ])
  expect(msgs.messages[1].sender).toBe('Alice')
  expect(msgs.next_before).toBe('tok-prev')

  const found = JSON.parse(
    (
      await rpc('tools/call', {
        name: 'search_messages',
        arguments: {query: 'First'},
      })
    ).result.content?.[0].text ?? '{}',
  )
  expect(found.count).toBe(1)
  expect(found.results[0].event_id).toBe('$e1')

  const sent = JSON.parse(
    (
      await rpc('tools/call', {
        name: 'send_message',
        arguments: {room_id: '!wa1:outpost.dmit.ro', body: 'On my way'},
      })
    ).result.content?.[0].text ?? '{}',
  )
  expect(sent).toEqual({room_id: '!wa1:outpost.dmit.ro', event_id: '$sent1'})

  const unconfigured = await services.matrix.fetch(
    new Request('https://matrix.mcp.dmit.ro/', {method: 'POST', body: '{}'}),
    {OAUTH_KV: makeKv()},
  )
  expect(unconfigured.status).toBe(503)
})

test('guava OAuth PAR + PKCE flow and token refresh rotation', async () => {
  const kv = makeKv()
  const tokens = makeOAuthTokens()
  const config: GuavaConfig = {
    apiUrl: 'https://api-test.guavahealth.com',
    clientId: 'guava_test_client_123',
    clientSecret: 'secret_xyz',
    scopes: 'offline_access launch/patient profile patient/sleep.rs',
    redirectUri: 'https://guava.mcp.dmit.ro/oauth/callback',
    kv,
    tokens,
  }

  let parBody = new URLSearchParams()
  let tokenBody = new URLSearchParams()
  let refreshCalls = 0
  let sleepCalls = 0

  vi.stubGlobal('fetch', async (input: unknown, init?: RequestInit) => {
    const url = String(input)
    if (url === 'https://api-test.guavahealth.com/oauth/par') {
      parBody = new URLSearchParams(String(init?.body ?? ''))
      return Response.json({
        request_uri: 'urn:ietf:params:oauth:request_uri:abc',
        expires_in: 600,
      })
    }
    if (url === 'https://api-test.guavahealth.com/oauth/token') {
      tokenBody = new URLSearchParams(String(init?.body ?? ''))
      if (tokenBody.get('grant_type') === 'authorization_code') {
        return Response.json({
          access_token: 'at-1',
          refresh_token: 'rt-1',
          expires_in: 1,
          scope: config.scopes,
          patient: 'pat-42',
        })
      }
      refreshCalls++
      expect(tokenBody.get('refresh_token')).toBe('rt-1')
      return Response.json({
        access_token: 'at-2',
        refresh_token: 'rt-2',
        expires_in: 3600,
      })
    }
    if (url === 'https://api-test.guavahealth.com/v1/sleep/_search') {
      sleepCalls++
      const auth = new Headers(init?.headers).get('authorization')
      expect(auth).toBe('Bearer at-2')
      return Response.json({
        entries: [
          {
            source: 'fitbit.com',
            start_time: '2026-12-13T23:00:00Z',
            end_time: '2026-12-14T07:00:00Z',
            seconds_deep: 4200,
            stages: [
              {start: '2026-12-13T23:00:00Z', stage: 'light', seconds: 600},
            ],
          },
        ],
        link: [
          {
            relation: 'next',
            url: 'https://api-test.guavahealth.com/v1/sleep/_search?after=p2',
          },
        ],
      })
    }
    throw new Error(`Unexpected fetch: ${url}`)
  })

  const redirect = await startGuavaAuth(config, {
    redirectUri: 'https://oauth-redirect.googleusercontent.com/r/1',
  })
  expect(redirect.status).toBe(302)
  expect(parBody.get('code_challenge_method')).toBe('S256')
  expect(parBody.get('aud')).toBe('https://api-test.guavahealth.com/fhir/R4')
  const state = parBody.get('state') ?? ''
  expect(state.length).toBeGreaterThan(10)
  expect(redirect.headers.get('location')).toBe(
    'https://guavahealth.com/oauth/authorize?' +
      'client_id=guava_test_client_123&' +
      'request_uri=urn%3Aietf%3Aparams%3Aoauth%3Arequest_uri%3Aabc',
  )

  const finished = await finishGuavaAuth<{redirectUri: string}>(
    new Request(
      `https://guava.mcp.dmit.ro/oauth/callback?code=code-1&state=${state}`,
    ),
    config,
  )
  expect(finished.userId).toBe('pat-42')
  expect(tokenBody.get('code')).toBe('code-1')
  expect(tokenBody.get('code_verifier')).toBeTruthy()

  // Calling sleep triggers proactive refresh (expires_in=1s < 5m buffer)
  // and strips stages by default.
  const res = await proxyGuava(
    new Request('https://guava.mcp.dmit.ro/', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: {name: 'get_sleep', arguments: {}},
      }),
    }),
    config,
    finished.props,
  )
  const rpc = (await res.json()) as {
    result: {content: {text: string}[]}
  }
  const parsed = JSON.parse(rpc.result.content[0].text)
  expect(refreshCalls).toBe(1)
  expect(sleepCalls).toBe(1)
  expect(parsed.entries[0].stages).toBeUndefined()
  expect(parsed.entries[0].seconds_deep).toBe(4200)
  expect(parsed.next_url).toBe(
    'https://api-test.guavahealth.com/v1/sleep/_search?after=p2',
  )

  const stored = await tokens
    .getByName(`guava:${finished.props.guavaGrantId}`)
    .getToken({
      tokenUrl: `${config.apiUrl}/oauth/token`,
      clientId: config.clientId,
      clientSecret: config.clientSecret,
      missingMessage: 'missing',
      errorPrefix: 'err',
    })
  expect(stored.refresh_token).toBe('rt-2')
})

test('proxyGuava splits high-volume metrics and checks next_url', async () => {
  const tokens = makeOAuthTokens({
    'guava:g1': {
      access_token: 'at-live',
      refresh_token: 'rt-live',
      expires_at: Date.now() + 3600_000,
    },
  })
  const config: GuavaConfig = {
    apiUrl: 'https://api-test.guavahealth.com',
    clientId: 'cid',
    clientSecret: 'csec',
    scopes: 'offline_access',
    redirectUri: 'https://guava.mcp.dmit.ro/oauth/callback',
    kv: makeKv(),
    tokens,
  }

  const seenTypes: string[] = []
  vi.stubGlobal('fetch', async (input: unknown, init?: RequestInit) => {
    const url = String(input)
    if (url === 'https://api-test.guavahealth.com/v1/metrics/_search') {
      const types =
        new URLSearchParams(String(init?.body ?? '')).get('types') ?? ''
      seenTypes.push(types)
      return Response.json({entries: [{type: types, value: 1}]})
    }
    throw new Error(`Unexpected fetch: ${url}`)
  })

  const call = async (name: string, args: Record<string, unknown>) => {
    const res = await proxyGuava(
      new Request('https://guava.mcp.dmit.ro/', {
        method: 'POST',
        headers: {'content-type': 'application/json'},
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: {name, arguments: args},
        }),
      }),
      config,
      {guavaGrantId: 'g1'},
    )
    return (await res.json()) as {
      result: {isError?: boolean; content: {text: string}[]}
    }
  }

  const multi = await call('get_metrics', {
    types: ['resting_heart_rate', 'weight', 'height'],
  })
  expect(multi.result.isError).toBeUndefined()
  expect(seenTypes.sort()).toEqual(['resting_heart_rate', 'weight,height'])

  const ssrf = await call('search_fhir', {
    next_url: 'https://evil.example/steal',
  })
  expect(ssrf.result.isError).toBe(true)
  expect(ssrf.result.content[0].text).toContain('origin')

  const badPath = await call('get_sleep', {
    next_url: 'https://api-test.guavahealth.com/oauth/revoke',
  })
  expect(badPath.result.isError).toBe(true)
  expect(badPath.result.content[0].text).toContain('path')

  // Concurrent tool calls (proactive refresh and 401 retry) coalesce onto one
  // refresh-token rotation and never reuse a spent refresh token.
  await tokens.getByName('guava:g2').save({
    access_token: 'at-old',
    refresh_token: 'rt-1',
    expires_at: Date.now() + 1000,
  })
  const usedRefreshTokens = new Set<string>()
  let refreshCount = 0
  let tokenVersion = 1
  vi.stubGlobal('fetch', async (input: unknown, init?: RequestInit) => {
    const url = String(input)
    if (url === 'https://api-test.guavahealth.com/oauth/token') {
      const rt =
        new URLSearchParams(String(init?.body ?? '')).get('refresh_token') ?? ''
      if (usedRefreshTokens.has(rt)) {
        return new Response('Refresh token reuse detected. Grant revoked.', {
          status: 400,
        })
      }
      usedRefreshTokens.add(rt)
      refreshCount++
      await new Promise(resolve => setTimeout(resolve, 10))
      tokenVersion++
      return Response.json({
        access_token: `at-${tokenVersion}`,
        refresh_token: `rt-${tokenVersion}`,
        expires_in: 3600,
      })
    }
    if (url === 'https://api-test.guavahealth.com/v1/metrics/_search') {
      const auth = new Headers(init?.headers).get('authorization')
      if (auth === 'Bearer at-2') return Response.json({entries: []})
      return new Response('Unauthorized', {status: 401})
    }
    if (url === 'https://api-test.guavahealth.com/v1/sleep/_search') {
      const auth = new Headers(init?.headers).get('authorization')
      if (auth === 'Bearer at-2') return Response.json({entries: []})
      return new Response('Unauthorized', {status: 401})
    }
    if (url === 'https://api-test.guavahealth.com/v1/water/_search') {
      const auth = new Headers(init?.headers).get('authorization')
      if (auth === 'Bearer at-3') return Response.json({entries: []})
      return new Response('Unauthorized', {status: 401})
    }
    throw new Error(`Unexpected fetch: ${url}`)
  })
  const makeCall = (id: number, name: string, args: Record<string, unknown>) =>
    proxyGuava(
      new Request('https://guava.mcp.dmit.ro/', {
        method: 'POST',
        headers: {'content-type': 'application/json'},
        body: JSON.stringify({
          jsonrpc: '2.0',
          id,
          method: 'tools/call',
          params: {name, arguments: args},
        }),
      }),
      config,
      {guavaGrantId: 'g2'},
    )

  const proactive = await Promise.all([
    makeCall(2, 'get_metrics', {types: ['steps', 'heart_rate', 'steps']}),
    makeCall(3, 'get_sleep', {}),
    makeCall(4, 'get_sleep', {}),
  ])
  for (const res of proactive) {
    const rpc = await res.json<{result: {isError?: boolean}}>()
    expect(rpc.result.isError).toBeUndefined()
  }
  expect(refreshCount).toBe(1)

  // Parallel 401 retries on a revoked access token also rotate only once.
  const retries = await Promise.all([
    makeCall(5, 'get_water', {}),
    makeCall(6, 'get_water', {}),
    makeCall(7, 'get_water', {}),
  ])
  for (const res of retries) {
    const rpc = await res.json<{result: {isError?: boolean}}>()
    expect(rpc.result.isError).toBeUndefined()
  }
  expect(refreshCount).toBe(2)
})

test('guava federated OAuth works end-to-end through worker.fetch', async () => {
  const env = {
    ...workerEnv(),
    GUAVA_API_URL: 'https://api.guavahealth.com',
    GUAVA_CLIENT_ID: 'guava_live_cid',
    GUAVA_CLIENT_SECRET: 'guava_live_secret',
  }
  const send = (req: Request) => worker.fetch(req, env, {} as ExecutionContext)

  const unconfigured = await worker.fetch(
    new Request('https://guava.mcp.dmit.ro/oauth/authorize'),
    workerEnv(),
    {} as ExecutionContext,
  )
  expect(unconfigured.status).toBe(400)
  expect(
    (
      await services.guava.fetch(
        new Request('https://guava.mcp.dmit.ro/', {method: 'POST', body: '{}'}),
        {OAUTH_KV: makeKv()},
        undefined,
      )
    ).status,
  ).toBe(503)

  const redirectUri = 'https://oauth-redirect.googleusercontent.com/r/guava'
  const regRes = await send(
    new Request('https://guava.mcp.dmit.ro/register', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({
        redirect_uris: [redirectUri],
        token_endpoint_auth_method: 'none',
      }),
    }),
  )
  expect(regRes.status).toBe(201)
  const {client_id: clientId} = await regRes.json<{client_id: string}>()

  const verifier = 'v'.repeat(48)
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(verifier),
  )
  const challenge = b64url(new Uint8Array(digest))

  let guavaState = ''
  vi.stubGlobal('fetch', async (input: unknown, init?: RequestInit) => {
    const url = String(input)
    if (url === 'https://api.guavahealth.com/oauth/par') {
      guavaState =
        new URLSearchParams(String(init?.body ?? '')).get('state') ?? ''
      return Response.json({
        request_uri: 'urn:ietf:params:oauth:request_uri:live1',
        expires_in: 600,
      })
    }
    if (url === 'https://api.guavahealth.com/oauth/token') {
      return Response.json({
        access_token: 'guava-at',
        refresh_token: 'guava-rt',
        expires_in: 3600,
        scope: 'profile',
        patient: 'pat-live',
      })
    }
    if (url === 'https://api.guavahealth.com/v1/me') {
      expect(new Headers(init?.headers).get('authorization')).toBe(
        'Bearer guava-at',
      )
      return Response.json({profile: {id: 'p1', given_name: 'Dmytro'}})
    }
    throw new Error(`Unexpected fetch: ${url}`)
  })

  const authUrl = `https://guava.mcp.dmit.ro/oauth/authorize?${new URLSearchParams(
    {
      response_type: 'code',
      client_id: clientId,
      redirect_uri: redirectUri,
      scope: 'mcp:tools',
      state: 'gemini-state',
      code_challenge: challenge,
      code_challenge_method: 'S256',
      resource: 'https://guava.mcp.dmit.ro/',
    },
  )}`
  const authRes = await send(new Request(authUrl))
  expect(authRes.status).toBe(302)
  expect(authRes.headers.get('location')).toContain(
    'https://guavahealth.com/oauth/authorize?',
  )

  const cbRes = await send(
    new Request(
      `https://guava.mcp.dmit.ro/oauth/callback?code=g-code&state=${guavaState}`,
    ),
  )
  expect(cbRes.status).toBe(302)
  const geminiRedirect = new URL(cbRes.headers.get('location') ?? '')
  expect(geminiRedirect.origin + geminiRedirect.pathname).toBe(redirectUri)
  const mcpCode = geminiRedirect.searchParams.get('code') ?? ''
  expect(mcpCode).toBeTruthy()

  const tokRes = await send(
    new Request('https://guava.mcp.dmit.ro/oauth/token', {
      method: 'POST',
      headers: {'content-type': 'application/x-www-form-urlencoded'},
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: mcpCode,
        client_id: clientId,
        redirect_uri: redirectUri,
        code_verifier: verifier,
        resource: 'https://guava.mcp.dmit.ro/',
      }),
    }),
  )
  expect(tokRes.status).toBe(200)
  const {access_token: mcpToken} = await tokRes.json<{access_token: string}>()

  const mcpRes = await send(
    new Request('https://guava.mcp.dmit.ro/', {
      method: 'POST',
      headers: {
        authorization: `Bearer ${mcpToken}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: {name: 'get_profile', arguments: {}},
      }),
    }),
  )
  expect(mcpRes.status).toBe(200)
  const rpc = await mcpRes.json<{result: {content: {text: string}[]}}>()
  expect(JSON.parse(rpc.result.content[0].text)).toEqual({
    profile: {id: 'p1', given_name: 'Dmytro'},
    patient: 'pat-live',
    scope: 'profile',
  })
})
