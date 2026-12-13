import {clearRelayTokenCache, getGoogleIdToken, type RelayConfig} from '#relay'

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

export async function forward(
  url: string,
  request: Request,
  body: ArrayBuffer | undefined,
  credentials: Record<string, string>,
  relay?: RelayConfig,
): Promise<Response> {
  const headers = new Headers()
  for (const name of FORWARD_REQUEST_HEADERS) {
    const value = request.headers.get(name)
    if (value) headers.set(name, value)
  }
  if (!headers.has('accept')) {
    headers.set('accept', 'application/json, text/event-stream')
  }
  for (const [name, value] of Object.entries(credentials))
    headers.set(name, value)
  headers.set('user-agent', USER_AGENT)

  let fetchUrl = url
  if (relay) {
    const audience = new URL(relay.url).origin
    const idToken = await getGoogleIdToken(relay.serviceAccount, audience)
    headers.set('x-serverless-authorization', `Bearer ${idToken}`)
    headers.set('x-target-url', url)
    fetchUrl = relay.url
  }

  const upstream = await fetch(fetchUrl, {
    method: request.method,
    headers,
    body,
    redirect: 'error',
  })
  if (relay && upstream.status === 401) clearRelayTokenCache()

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

export async function proxyRemote(
  request: Request,
  url: string,
  credentials: Record<string, string>,
  relay?: RelayConfig,
) {
  const response = await forward(
    url,
    request,
    request.body ? await request.arrayBuffer() : undefined,
    credentials,
    relay,
  )
  if (response.status !== 401) return response
  await response.body?.cancel()
  return new Response('Upstream authentication failed', {status: 502})
}
