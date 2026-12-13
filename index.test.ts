import {afterEach, expect, test, vi} from 'vitest'
import {verifyAccessJwt} from '#access'
import {proxyGurkerl} from '#gurkerl'
import worker from '#index'
import {proxyMatrix} from '#matrix'
import {clearRelayTokenCache} from '#relay'
import {services} from '#services'
import {proxyShop} from '#shop'

vi.mock('cloudflare:workers', () => ({WorkerEntrypoint: class {}}))

const KV_KEY = 'upstream:gurkerl'

afterEach(() => {
  vi.unstubAllGlobals()
  clearRelayTokenCache()
})

function makeKv(initial: Record<string, string> = {}): KVNamespace {
  const store = new Map(Object.entries(initial))
  return {
    get: async (key: string) => store.get(key) ?? null,
    put: async (key: string, value: string) => {
      store.set(key, value)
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

  const res = await proxyGurkerl(req, kv)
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
  const res = await proxyGurkerl(req, kv)
  expect(res.status).toBe(204)
  expect(seenBody).toBeUndefined()
})

test('proxyGurkerl refreshes expired token and persists rotated refresh token', async () => {
  const kv = makeKv({
    [KV_KEY]: JSON.stringify({
      client_id: 'cid',
      access_token: 'tok-old',
      refresh_token: 'rt-old',
      expires_at: Date.now() - 1000,
    }),
  })
  const calls: string[] = []

  vi.stubGlobal('fetch', async (input: unknown, init?: RequestInit) => {
    const url = String(input)
    calls.push(url)
    if (url.includes('/oauth2/token')) {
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

  const req = new Request('https://gurkerl.mcp.dmit.ro/', {
    method: 'POST',
    headers: {'content-type': 'application/json'},
    body: JSON.stringify({jsonrpc: '2.0', id: 1, method: 'ping'}),
  })

  const res = await proxyGurkerl(req, kv)
  expect(res.status).toBe(200)
  expect(calls).toEqual([
    'https://identity.gurkerl.at/oauth2/token',
    'https://mcp.gurkerl.at/mcp',
  ])

  const saved = JSON.parse((await kv.get(KV_KEY)) ?? '{}')
  expect(saved.access_token).toBe('tok-new')
  expect(saved.refresh_token).toBe('rt-new')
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

  const res = await proxyGurkerl(req, kv)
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
    kv,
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

function workerEnv() {
  return {
    OAUTH_KV: makeKv(),
    GITHUB_OAUTH_KV: makeKv(),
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
    expect((await get(doc.authorization_endpoint)).status).toBe(401)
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
