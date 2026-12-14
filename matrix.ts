export interface MatrixConfig {
  url: string
  token: string
  cfAccessClientId?: string
  cfAccessClientSecret?: string
}

interface MatrixEvent {
  event_id?: string
  room_id?: string
  type: string
  sender?: string
  origin_server_ts?: number
  state_key?: string
  content?: Record<string, unknown>
}

interface SyncResponse {
  rooms?: {
    join?: Record<
      string,
      {
        state?: {events?: MatrixEvent[]}
        timeline?: {events?: MatrixEvent[]}
      }
    >
  }
}

interface MessagesResponse {
  chunk?: MatrixEvent[]
  end?: string
}

interface SearchResponse {
  search_categories?: {
    room_events?: {
      count?: number
      results?: {result?: MatrixEvent}[]
    }
  }
}

interface JoinedMembersResponse {
  joined?: Record<string, {display_name?: string | null}>
}

const PLATFORMS = [
  'whatsapp',
  'telegram',
  'signal',
  'messenger',
  'instagram',
  'matrix',
] as const

type Platform = (typeof PLATFORMS)[number]

const READ_ONLY = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
} as const

const TOOLS = [
  {
    name: 'list_chats',
    description:
      'List chats and their room_id values, sorted by most recent message. ' +
      'Call this first to find a person or group before reading or sending.',
    annotations: READ_ONLY,
    inputSchema: {
      type: 'object',
      properties: {
        query: {
          type: 'string',
          description:
            'Case-insensitive substring filter on chat or participant name.',
        },
        platform: {
          type: 'string',
          enum: PLATFORMS,
          description:
            "Filter by messaging platform (use 'messenger' for FB Messenger).",
        },
        limit: {
          type: 'integer',
          minimum: 1,
          maximum: 200,
          description: 'Maximum number of chats to return (default 50).',
        },
      },
    },
  },
  {
    name: 'read_messages',
    description:
      'Read recent messages from a chat room in chronological order. ' +
      'Get room_id from list_chats or search_messages.',
    annotations: READ_ONLY,
    inputSchema: {
      type: 'object',
      required: ['room_id'],
      properties: {
        room_id: {
          type: 'string',
          description: 'Matrix room_id from list_chats (starts with !).',
        },
        limit: {
          type: 'integer',
          minimum: 1,
          maximum: 100,
          description: 'Maximum number of messages to fetch (default 30).',
        },
        before: {
          type: 'string',
          description:
            'Pagination token (next_before) to fetch older messages.',
        },
      },
    },
  },
  {
    name: 'search_messages',
    description: 'Full-text search across all bridged messaging platforms.',
    annotations: READ_ONLY,
    inputSchema: {
      type: 'object',
      required: ['query'],
      properties: {
        query: {type: 'string', description: 'Search text.'},
        room_id: {
          type: 'string',
          description: 'Optional room_id from list_chats to narrow search.',
        },
        limit: {
          type: 'integer',
          minimum: 1,
          maximum: 50,
          description: 'Maximum results to return (default 20).',
        },
      },
    },
  },
  {
    name: 'send_message',
    description:
      'Send a text message to a chat room (forwarded to the bridged app). ' +
      'First call list_chats with query and platform to get room_id.',
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      required: ['room_id', 'body'],
      properties: {
        room_id: {
          type: 'string',
          description: 'Matrix room_id from list_chats (starts with !).',
        },
        body: {type: 'string', description: 'Plain text message body.'},
      },
    },
  },
] as const

const SYNC_FILTER = JSON.stringify({
  presence: {types: []},
  account_data: {types: []},
  room: {
    ephemeral: {types: []},
    account_data: {types: []},
    state: {
      types: ['m.room.name', 'm.room.member', 'm.bridge'],
      lazy_load_members: true,
    },
    // Tuwunel applies limit before filtering event types, so 1 misses rooms
    // whose latest event is a member join, reaction, or bridge state update.
    timeline: {types: ['m.room.message'], limit: 20},
  },
})

function clamp(value: unknown, fallback: number, max: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) return fallback
  return Math.max(1, Math.min(max, Math.floor(value)))
}

function isoTime(ts?: number): string | null {
  return typeof ts === 'number' ? new Date(ts).toISOString() : null
}

function normalizePlatform(raw: string): Platform {
  const s = raw.toLowerCase()
  if (s.startsWith('whatsapp')) return 'whatsapp'
  if (s.startsWith('telegram')) return 'telegram'
  if (s.startsWith('signal')) return 'signal'
  if (
    s.startsWith('facebook') ||
    s.startsWith('meta') ||
    s.startsWith('messenger')
  )
    return 'messenger'
  if (s.startsWith('instagram')) return 'instagram'
  return 'matrix'
}

function detectPlatform(events: MatrixEvent[]): Platform {
  for (const ev of events) {
    if (ev.type === 'm.bridge') {
      const protocol = ev.content?.protocol as {id?: string} | undefined
      if (protocol?.id) return normalizePlatform(protocol.id)
    }
  }
  for (const ev of events) {
    const id = ev.state_key ?? ev.sender ?? ''
    if (id.startsWith('@whatsapp_')) return 'whatsapp'
    if (id.startsWith('@telegram_')) return 'telegram'
    if (id.startsWith('@signal_')) return 'signal'
    if (id.startsWith('@meta_') || id.startsWith('@facebook_'))
      return 'messenger'
    if (id.startsWith('@instagram_')) return 'instagram'
  }
  return 'matrix'
}

async function matrixFetch<T>(
  config: MatrixConfig,
  path: string,
  init: RequestInit = {},
): Promise<T> {
  const headers = new Headers(init.headers)
  headers.set('authorization', `Bearer ${config.token}`)
  if (
    Boolean(config.cfAccessClientId) !== Boolean(config.cfAccessClientSecret)
  ) {
    throw new Error(
      'Both MATRIX_CF_ACCESS_CLIENT_ID and MATRIX_CF_ACCESS_CLIENT_SECRET must be set together',
    )
  }
  if (config.cfAccessClientId && config.cfAccessClientSecret) {
    headers.set('cf-access-client-id', config.cfAccessClientId)
    headers.set('cf-access-client-secret', config.cfAccessClientSecret)
  }
  if (init.body && !headers.has('content-type')) {
    headers.set('content-type', 'application/json')
  }
  const res = await fetch(`${config.url.replace(/\/$/, '')}${path}`, {
    ...init,
    headers,
    redirect: 'error',
  })
  if (!res.ok) {
    const text = await res.text().catch(() => '')
    throw new Error(`Matrix API ${res.status}: ${text.slice(0, 200)}`)
  }
  return res.json<T>()
}

async function callTool(
  config: MatrixConfig,
  name: string,
  args: Record<string, unknown>,
): Promise<unknown> {
  if (name === 'list_chats') {
    const query =
      typeof args.query === 'string' ? args.query.trim().toLowerCase() : ''
    let platform = ''
    if (args.platform !== undefined) {
      if (
        typeof args.platform !== 'string' ||
        !(PLATFORMS as readonly string[]).includes(
          args.platform.trim().toLowerCase(),
        )
      ) {
        throw new Error(`platform must be one of: ${PLATFORMS.join(', ')}`)
      }
      platform = args.platform.trim().toLowerCase()
    }
    const limit = clamp(args.limit, 50, 200)
    const [sync, whoami] = await Promise.all([
      matrixFetch<SyncResponse>(
        config,
        `/_matrix/client/v3/sync?timeout=0&filter=${encodeURIComponent(SYNC_FILTER)}`,
      ),
      matrixFetch<{user_id?: string}>(
        config,
        '/_matrix/client/v3/account/whoami',
      ).catch(() => ({user_id: undefined})),
    ])
    const selfId = whoami.user_id
    const chats = Object.entries(sync.rooms?.join ?? {}).map(
      ([roomId, room]) => {
        const state = room.state?.events ?? []
        const timeline = room.timeline?.events ?? []
        const nameEvent = state.find(e => e.type === 'm.room.name')
        const members = state
          .filter(
            e =>
              e.type === 'm.room.member' &&
              e.state_key !== selfId &&
              e.content?.membership === 'join' &&
              typeof e.content?.displayname === 'string',
          )
          .map(e => e.content?.displayname as string)
        const roomName =
          typeof nameEvent?.content?.name === 'string' &&
          nameEvent.content.name.trim()
            ? nameEvent.content.name.trim()
            : members.slice(0, 3).join(', ') || roomId
        const last = timeline.at(-1)
        const ts = last?.origin_server_ts ?? 0
        return {
          room_id: roomId,
          name: roomName,
          platform: detectPlatform([...state, ...timeline]),
          last_message_at: ts ? isoTime(ts) : null,
          last_message:
            typeof last?.content?.body === 'string'
              ? last.content.body.slice(0, 200)
              : null,
          _search: [roomName, ...members].join(' ').toLowerCase(),
          _ts: ts,
        }
      },
    )
    const matched = chats
      .filter(
        c =>
          (!platform || c.platform === platform) &&
          (!query || c._search.includes(query)),
      )
      .sort((a, b) => b._ts - a._ts)
    return {
      chats: matched
        .slice(0, limit)
        .map(({_ts: _, _search: __, ...rest}) => rest),
      total: matched.length,
    }
  }

  if (name === 'read_messages') {
    const roomId = args.room_id
    if (typeof roomId !== 'string' || !roomId.startsWith('!')) {
      throw new Error('room_id must be a Matrix room ID starting with !')
    }
    const limit = clamp(args.limit, 30, 100)
    const before = typeof args.before === 'string' ? args.before : undefined
    const enc = encodeURIComponent(roomId)
    const params = new URLSearchParams({
      dir: 'b',
      limit: String(limit),
      filter: JSON.stringify({types: ['m.room.message']}),
    })
    if (before) params.set('from', before)
    const [msgs, members] = await Promise.all([
      matrixFetch<MessagesResponse>(
        config,
        `/_matrix/client/v3/rooms/${enc}/messages?${params}`,
      ),
      matrixFetch<JoinedMembersResponse>(
        config,
        `/_matrix/client/v3/rooms/${enc}/joined_members`,
      ).catch(() => ({joined: {}}) as JoinedMembersResponse),
    ])
    const names = members.joined ?? {}
    const messages = (msgs.chunk ?? [])
      .filter(e => e.type === 'm.room.message')
      .reverse()
      .map(e => {
        const senderId = e.sender ?? ''
        return {
          event_id: e.event_id ?? null,
          timestamp: isoTime(e.origin_server_ts),
          sender: names[senderId]?.display_name || senderId,
          sender_id: senderId,
          msgtype:
            typeof e.content?.msgtype === 'string' ? e.content.msgtype : null,
          body: typeof e.content?.body === 'string' ? e.content.body : null,
        }
      })
    return {
      room_id: roomId,
      messages,
      next_before: msgs.end ?? null,
    }
  }

  if (name === 'search_messages') {
    const query = typeof args.query === 'string' ? args.query.trim() : ''
    if (!query) throw new Error('query must be a non-empty string')
    const limit = clamp(args.limit, 20, 50)
    const roomId = typeof args.room_id === 'string' ? args.room_id : undefined
    if (roomId && !roomId.startsWith('!')) {
      throw new Error('room_id must start with !')
    }
    const res = await matrixFetch<SearchResponse>(
      config,
      '/_matrix/client/v3/search',
      {
        method: 'POST',
        body: JSON.stringify({
          search_categories: {
            room_events: {
              search_term: query,
              order_by: 'recent',
              keys: ['content.body'],
              filter: {
                limit,
                ...(roomId ? {rooms: [roomId]} : {}),
              },
            },
          },
        }),
      },
    )
    const group = res.search_categories?.room_events
    const results = (group?.results ?? [])
      .slice(0, limit)
      .map(item => item.result)
      .filter((ev): ev is MatrixEvent => Boolean(ev))
      .map(ev => ({
        room_id: ev.room_id ?? null,
        event_id: ev.event_id ?? null,
        timestamp: isoTime(ev.origin_server_ts),
        sender: ev.sender ?? null,
        body: typeof ev.content?.body === 'string' ? ev.content.body : null,
      }))
    return {count: group?.count ?? results.length, results}
  }

  if (name === 'send_message') {
    const roomId = args.room_id
    const body = typeof args.body === 'string' ? args.body : ''
    if (typeof roomId !== 'string' || !roomId.startsWith('!')) {
      throw new Error('room_id must be a Matrix room ID starting with !')
    }
    if (!body.trim()) throw new Error('body must be a non-empty string')
    const enc = encodeURIComponent(roomId)
    const txnId = encodeURIComponent(crypto.randomUUID())
    const res = await matrixFetch<{event_id?: string}>(
      config,
      `/_matrix/client/v3/rooms/${enc}/send/m.room.message/${txnId}`,
      {
        method: 'PUT',
        body: JSON.stringify({msgtype: 'm.text', body}),
      },
    )
    return {room_id: roomId, event_id: res.event_id ?? null}
  }

  throw new Error(`Unknown tool: ${name}`)
}

export async function proxyMatrix(
  request: Request,
  config: MatrixConfig,
): Promise<Response> {
  if (request.method !== 'POST')
    return new Response(null, {status: 405, headers: {Allow: 'POST'}})
  const rpc = await request
    .json<{
      id?: string | number
      method: string
      params?: {name?: string; arguments?: Record<string, unknown>}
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
      serverInfo: {name: 'Matrix', version: '1'},
      capabilities: {tools: {}},
    })
  if (method === 'ping') return reply({})
  if (method === 'tools/list') return reply({tools: TOOLS})
  if (method === 'tools/call' && typeof params?.name === 'string') {
    try {
      const result = await callTool(config, params.name, params.arguments ?? {})
      return reply({
        content: [{type: 'text', text: JSON.stringify(result, null, 2)}],
      })
    } catch (error) {
      return reply({
        isError: true,
        content: [
          {
            type: 'text',
            text: error instanceof Error ? error.message : String(error),
          },
        ],
      })
    }
  }
  return Response.json({
    jsonrpc: '2.0',
    id,
    error: {code: -32601, message: 'Unsupported Matrix method or tool'},
  })
}
