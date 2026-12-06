import {afterEach, expect, test, vi} from 'vitest'
import {verifyAccessJwt} from '#access'
import {proxyGurkerl} from '#gurkerl'

const KV_KEY = 'upstream:gurkerl'

afterEach(() => {
  vi.unstubAllGlobals()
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

  const req = new Request('https://mcp.dmit.ro/gurkerl', {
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

  const req = new Request('https://mcp.dmit.ro/gurkerl', {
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

  const req = new Request('https://mcp.dmit.ro/gurkerl', {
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

  const req = new Request('https://mcp.dmit.ro/gurkerl', {
    method: 'POST',
    headers: {'content-type': 'application/json'},
    body: JSON.stringify({jsonrpc: '2.0', id: 1, method: 'ping'}),
  })

  const res = await proxyGurkerl(req, kv)
  expect(res.status).toBe(502)
  expect(mcpAttempts).toBe(2)
})
