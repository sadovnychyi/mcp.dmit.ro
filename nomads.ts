import {proxyRemote} from '#proxy'

// Nomads is stateless, negotiates 2024-11-05 and rejects ping.
export async function proxyNomads(
  request: Request,
  username: string,
  key: string,
) {
  if (request.method !== 'POST')
    return new Response(null, {status: 405, headers: {Allow: 'POST'}})
  const rpc = await request
    .clone()
    .json<{method: string; id?: string | number}>()
    .catch(() => null)
  if (!rpc || typeof rpc.method !== 'string')
    return new Response('Invalid request', {status: 400})
  const {id, method} = rpc
  if (id === undefined) return new Response(null, {status: 202})
  if (method === 'ping') return Response.json({jsonrpc: '2.0', id, result: {}})
  if (method === 'initialize')
    return Response.json({
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2025-11-25',
        serverInfo: {
          name: 'Nomads.com',
          version: '1',
          icons: [
            {
              src: 'https://nomads.mcp.dmit.ro/favicon.ico',
              mimeType: 'image/png',
            },
          ],
        },
        capabilities: {tools: {}},
      },
    })
  return proxyRemote(request, 'https://nomads.com/mcp', {
    authorization: `Bearer ${username}:${key}`,
    'mcp-protocol-version': '2024-11-05',
  })
}
