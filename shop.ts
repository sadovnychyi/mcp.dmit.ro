// Shop needs 2026 metadata per request. Gemini uses initialize.
const VERSION = '2026-07-28'
const CLIENT = {name: 'mcp-dmit-ro', version: '1'}
const GUEST_TOOLS = new Set([
  'search_catalog',
  'lookup_catalog',
  'get_product',
  'search_locations',
  'lookup_locations',
])

export async function proxyShop(request: Request): Promise<Response> {
  if (request.method !== 'POST')
    return new Response(null, {status: 405, headers: {Allow: 'POST'}})
  const rpc = await request
    .json<{
      id?: string | number
      method: string
      params?: {name?: string; arguments?: unknown}
    }>()
    .catch(() => null)
  if (!rpc || typeof rpc.method !== 'string')
    return new Response('Invalid request', {status: 400})
  const {id, method, params} = rpc
  if (id === undefined) return new Response(null, {status: 202})
  const reply = (result: unknown) => Response.json({jsonrpc: '2.0', id, result})
  if (method === 'initialize')
    return reply({
      protocolVersion: '2025-11-25',
      serverInfo: {name: 'Shop', version: '1'},
      capabilities: {tools: {}},
    })
  if (method === 'ping') return reply({})
  const name = method === 'tools/call' ? params?.name : undefined
  if (method !== 'tools/list' && (!name || !GUEST_TOOLS.has(name)))
    return Response.json({
      jsonrpc: '2.0',
      id,
      error: {code: -32601, message: 'Unsupported Shop method or tool'},
    })
  const res = await fetch('https://mcp.shop.com/', {
    method: 'POST',
    redirect: 'error',
    headers: {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      'MCP-Protocol-Version': VERSION,
      'Mcp-Method': method,
      ...(name ? {'Mcp-Name': name} : {}),
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id,
      method,
      params: {
        ...(name ? {name, arguments: params?.arguments} : {}),
        _meta: {
          'io.modelcontextprotocol/protocolVersion': VERSION,
          'io.modelcontextprotocol/clientInfo': CLIENT,
          'io.modelcontextprotocol/clientCapabilities': {},
        },
      },
    }),
  })
  if (!res.headers.get('content-type')?.includes('application/json'))
    return new Response('Shop unavailable', {status: 502})
  const data = await res.json<{result?: {tools?: {name: string}[]}}>()
  if (method === 'tools/list' && data.result?.tools)
    return reply({
      tools: data.result.tools.filter(tool => GUEST_TOOLS.has(tool.name)),
    })
  return Response.json(data, {status: res.status})
}
