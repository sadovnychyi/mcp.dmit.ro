interface GurkerlTokenRecord {
  client_id: string
  access_token: string
  refresh_token: string
  expires_at: number
}

const GURKERL_KV_KEY = 'upstream:gurkerl'
const GURKERL_MCP_URL = 'https://mcp.gurkerl.at/mcp'
const GURKERL_TOKEN_URL = 'https://identity.gurkerl.at/oauth2/token'
const REFRESH_BUFFER_MS = 5 * 60_000
const USER_AGENT = 'mcp-dmit-ro/1.0'

const FORWARD_REQUEST_HEADERS = [
  'accept',
  'content-type',
  'mcp-session-id',
  'mcp-protocol-version',
  'last-event-id',
]

const FORWARD_RESPONSE_HEADERS = [
  'content-type',
  'mcp-session-id',
  'cache-control',
]

async function readToken(kv: KVNamespace): Promise<GurkerlTokenRecord> {
  const raw = await kv.get(GURKERL_KV_KEY)
  if (!raw) throw new Error(`Missing KV key ${GURKERL_KV_KEY}`)
  return JSON.parse(raw) as GurkerlTokenRecord
}

async function refreshToken(
  record: GurkerlTokenRecord,
  kv: KVNamespace,
): Promise<GurkerlTokenRecord> {
  const res = await fetch(GURKERL_TOKEN_URL, {
    method: 'POST',
    headers: {Accept: 'application/json', 'User-Agent': USER_AGENT},
    body: new URLSearchParams({
      grant_type: 'refresh_token',
      refresh_token: record.refresh_token,
      client_id: record.client_id,
    }),
  })
  if (!res.ok) throw new Error(`Gurkerl refresh failed: HTTP ${res.status}`)

  const body = (await res.json()) as {
    access_token?: string
    refresh_token?: string
    expires_in?: number
  }
  if (!body.access_token) {
    throw new Error('Gurkerl refresh response missing access_token')
  }

  const updated: GurkerlTokenRecord = {
    ...record,
    access_token: body.access_token,
    refresh_token: body.refresh_token ?? record.refresh_token,
    expires_at: Date.now() + (body.expires_in ?? 3600) * 1000,
  }
  // ponytail: single KV key without distributed lock; add Durable Object if concurrent refreshes collide.
  await kv.put(GURKERL_KV_KEY, JSON.stringify(updated))
  return updated
}

async function getValidToken(kv: KVNamespace): Promise<GurkerlTokenRecord> {
  const record = await readToken(kv)
  if (Date.now() >= record.expires_at - REFRESH_BUFFER_MS) {
    return refreshToken(record, kv)
  }
  return record
}

function forwardOnce(
  request: Request,
  body: ArrayBuffer | undefined,
  accessToken: string,
): Promise<Response> {
  const headers = new Headers()
  for (const name of FORWARD_REQUEST_HEADERS) {
    const value = request.headers.get(name)
    if (value) headers.set(name, value)
  }
  if (!headers.has('accept')) {
    headers.set('accept', 'application/json, text/event-stream')
  }
  headers.set('authorization', `Bearer ${accessToken}`)
  headers.set('user-agent', USER_AGENT)

  return fetch(GURKERL_MCP_URL, {method: request.method, headers, body})
}

export async function proxyGurkerl(
  request: Request,
  kv: KVNamespace,
): Promise<Response> {
  let token = await getValidToken(kv)
  const body = request.body ? await request.arrayBuffer() : undefined

  let upstream = await forwardOnce(request, body, token.access_token)
  if (upstream.status === 401) {
    await upstream.body?.cancel()
    const latest = await readToken(kv)
    token =
      latest.access_token !== token.access_token
        ? latest
        : await refreshToken(latest, kv)
    upstream = await forwardOnce(request, body, token.access_token)
    if (upstream.status === 401) {
      await upstream.body?.cancel()
      return new Response('Upstream authentication failed', {status: 502})
    }
  }

  const responseHeaders = new Headers()
  for (const name of FORWARD_RESPONSE_HEADERS) {
    const value = upstream.headers.get(name)
    if (value) responseHeaders.set(name, value)
  }
  return new Response(upstream.body, {
    status: upstream.status,
    headers: responseHeaders,
  })
}
