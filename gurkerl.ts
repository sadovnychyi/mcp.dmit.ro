import {forward} from '#proxy'
import type {OAuthRefreshConfig, OAuthTokenStore} from '#tokens'

const GURKERL_MCP_URL = 'https://mcp.gurkerl.at/mcp'
const GURKERL_TOKEN_NAME = 'gurkerl'
const GURKERL_REFRESH: OAuthRefreshConfig = {
  tokenUrl: 'https://identity.gurkerl.at/oauth2/token',
  userAgent: 'mcp-dmit-ro/1.0',
  missingMessage: 'Missing KV key upstream:gurkerl',
  errorPrefix: 'Gurkerl refresh failed',
  kvSeedKey: 'upstream:gurkerl',
}

export async function proxyGurkerl(
  request: Request,
  tokens: DurableObjectNamespace<OAuthTokenStore>,
): Promise<Response> {
  const store = tokens.getByName(GURKERL_TOKEN_NAME)
  let token = await store.getToken(GURKERL_REFRESH)
  const body = request.body ? await request.arrayBuffer() : undefined

  const send = () =>
    forward(GURKERL_MCP_URL, request, body, {
      authorization: `Bearer ${token.access_token}`,
    })
  let upstream = await send()
  if (upstream.status === 401) {
    await upstream.body?.cancel()
    token = await store.getToken(GURKERL_REFRESH, token.access_token)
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
