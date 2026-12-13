import {forward} from '#proxy'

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
  // Concurrent refreshes can race because KV has no distributed lock.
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

export async function proxyGurkerl(
  request: Request,
  kv: KVNamespace,
): Promise<Response> {
  let token = await getValidToken(kv)
  const body = request.body ? await request.arrayBuffer() : undefined

  const send = () =>
    forward(GURKERL_MCP_URL, request, body, {
      authorization: `Bearer ${token.access_token}`,
    })
  let upstream = await send()
  if (upstream.status === 401) {
    await upstream.body?.cancel()
    const latest = await readToken(kv)
    token =
      latest.access_token !== token.access_token
        ? latest
        : await refreshToken(latest, kv)
    upstream = await send()
    if (upstream.status === 401) {
      await upstream.body?.cancel()
      return new Response('Upstream authentication failed', {status: 502})
    }
  }

  if (
    !body ||
    !upstream.ok ||
    !upstream.headers.get('content-type')?.startsWith('text/event-stream')
  )
    return upstream
  try {
    if (JSON.parse(new TextDecoder().decode(body)).method !== 'initialize')
      return upstream
  } catch {
    return upstream
  }

  // Gurkerl sends the handshake as a single SSE data line.
  const text = (await upstream.text()).replace(
    /^data: *(.+)$/gm,
    (line, data) => {
      try {
        const message = JSON.parse(data)
        const info = message.result?.serverInfo
        if (!info || info.icons?.length) return line
        info.title ??= 'Gurkerl'
        info.icons = [
          {
            src: 'https://gurkerl.mcp.dmit.ro/favicon.ico',
            mimeType: 'image/png',
            sizes: ['180x180'],
          },
        ]
        return `data: ${JSON.stringify(message)}`
      } catch {
        return line
      }
    },
  )
  return new Response(text, upstream)
}
