export interface GuavaConfig {
  apiUrl: string
  clientId: string
  clientSecret: string
  scopes: string
  redirectUri: string
  kv: KVNamespace
}

export interface GuavaGrantProps {
  guavaGrantId: string
}

interface GuavaTokenRecord {
  access_token: string
  refresh_token?: string
  expires_at: number
  scope?: string
  patient?: string
}

interface GuavaPendingAuth<TAuthRequest> {
  authRequest: TAuthRequest
  codeVerifier: string
}

interface GuavaSearchResponse {
  entries?: Record<string, unknown>[]
  link?: {relation?: string; url?: string}[]
}

export const DEFAULT_GUAVA_SCOPES = [
  'offline_access',
  'launch/patient',
  'profile',
  'patient/sleep.rs',
  'patient/steps.rs',
  'patient/activities.rs',
  'patient/vo2_max.rs',
  'patient/resting_heart_rate.rs',
  'patient/heart_rate_variability.rs',
  'patient/oxygen_saturation.rs',
  'patient/respiratory_rate.rs',
  'patient/heart_rate.rs',
  'patient/weight.rs',
  'patient/height.rs',
  'patient/blood_pressure.rs',
  'patient/blood_glucose.rs',
  'patient/body_temperature.rs',
  'patient/body_composition.rs',
  'patient/nutrition.rs',
  'patient/water.rs',
].join(' ')

const AUTHORIZE_URL = 'https://guavahealth.com/oauth/authorize'
const REFRESH_BUFFER_MS = 5 * 60_000
const STATE_TTL_SECONDS = 600
const TOKEN_TTL_SECONDS = 90 * 24 * 3600
const inFlightRefreshes = new Map<string, Promise<GuavaTokenRecord>>()

const METRIC_TYPES = [
  'resting_heart_rate',
  'heart_rate_variability',
  'oxygen_saturation',
  'respiratory_rate',
  'steps',
  'heart_rate',
  'vo2_max',
  'weight',
  'height',
  'systolic_blood_pressure',
  'diastolic_blood_pressure',
  'blood_glucose',
  'body_temperature',
  'body_fat',
  'body_water',
  'bone_mass',
  'muscle_mass',
  'lean_mass',
] as const

const HIGH_VOLUME_METRICS = new Set<string>([
  'steps',
  'heart_rate_variability',
  'resting_heart_rate',
  'vo2_max',
  'oxygen_saturation',
  'respiratory_rate',
  'blood_glucose',
  'heart_rate',
])

const FHIR_RESOURCES = [
  'Patient',
  'Practitioner',
  'AllergyIntolerance',
  'Condition',
  'Observation',
  'DiagnosticReport',
  'DocumentReference',
  'Encounter',
  'Procedure',
  'MedicationRequest',
  'Immunization',
  'Binary',
] as const

const METRIC_SET = new Set<string>(METRIC_TYPES)
const FHIR_SET = new Set<string>(FHIR_RESOURCES)

const READ_ONLY = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
}

const TOOLS = [
  {
    name: 'get_profile',
    description:
      'Get the connected Guava user profile, patient ID, and granted scopes.',
    annotations: READ_ONLY,
    inputSchema: {type: 'object', properties: {}},
  },
  {
    name: 'get_sleep',
    description:
      'Search sleep sessions (duration, deep/REM/light/awake totals, ' +
      'and optional stage intervals).',
    annotations: READ_ONLY,
    inputSchema: {
      type: 'object',
      properties: {
        start_time: {
          type: 'string',
          description:
            'Inclusive lower bound in ISO 8601 with timezone ' +
            '(e.g. 2026-12-01T00:00:00Z).',
        },
        end_time: {
          type: 'string',
          description: 'Exclusive upper bound in ISO 8601 with timezone.',
        },
        limit: {
          type: 'integer',
          minimum: 1,
          maximum: 1000,
          description: 'Page size (default 100, max 1000).',
        },
        include_stages: {
          type: 'boolean',
          description:
            'Include per-interval sleep stages array ' +
            '(default false to keep responses compact).',
        },
        next_url: {
          type: 'string',
          description: 'Pagination URL from a previous response next_url.',
        },
      },
    },
  },
  {
    name: 'get_activities',
    description:
      'Search physical, mental, and recovery activities/workouts ' +
      '(type, duration, energy, distance).',
    annotations: READ_ONLY,
    inputSchema: {
      type: 'object',
      properties: {
        start_time: {
          type: 'string',
          description: 'Inclusive lower bound in ISO 8601 with timezone.',
        },
        end_time: {
          type: 'string',
          description: 'Exclusive upper bound in ISO 8601 with timezone.',
        },
        limit: {
          type: 'integer',
          minimum: 1,
          maximum: 1000,
          description: 'Page size (default 100, max 1000).',
        },
        next_url: {
          type: 'string',
          description: 'Pagination URL from a previous response next_url.',
        },
      },
    },
  },
  {
    name: 'get_metrics',
    description:
      'Search over-time numeric health metrics such as resting_heart_rate, ' +
      'heart_rate_variability, steps, oxygen_saturation, weight, vo2_max, etc.',
    annotations: READ_ONLY,
    inputSchema: {
      type: 'object',
      properties: {
        types: {
          type: 'array',
          items: {type: 'string', enum: METRIC_TYPES},
          description:
            'Metric types to fetch (required unless next_url is provided).',
        },
        start_time: {
          type: 'string',
          description: 'Inclusive lower bound in ISO 8601 with timezone.',
        },
        end_time: {
          type: 'string',
          description: 'Exclusive upper bound in ISO 8601 with timezone.',
        },
        limit: {
          type: 'integer',
          minimum: 1,
          maximum: 10000,
          description: 'Page size (default 200, max 10000).',
        },
        next_url: {
          type: 'string',
          description: 'Pagination URL from a previous response next_url.',
        },
      },
    },
  },
  {
    name: 'get_nutrition',
    description: 'Search logged food and meal nutrition entries.',
    annotations: READ_ONLY,
    inputSchema: {
      type: 'object',
      properties: {
        start_time: {
          type: 'string',
          description: 'Inclusive lower bound in ISO 8601 with timezone.',
        },
        end_time: {
          type: 'string',
          description: 'Exclusive upper bound in ISO 8601 with timezone.',
        },
        limit: {
          type: 'integer',
          minimum: 1,
          maximum: 1000,
          description: 'Page size (default 100, max 1000).',
        },
        next_url: {
          type: 'string',
          description: 'Pagination URL from a previous response next_url.',
        },
      },
    },
  },
  {
    name: 'get_water',
    description: 'Search logged water intake entries.',
    annotations: READ_ONLY,
    inputSchema: {
      type: 'object',
      properties: {
        start_time: {
          type: 'string',
          description: 'Inclusive lower bound in ISO 8601 with timezone.',
        },
        end_time: {
          type: 'string',
          description: 'Exclusive upper bound in ISO 8601 with timezone.',
        },
        limit: {
          type: 'integer',
          minimum: 1,
          maximum: 1000,
          description: 'Page size (default 100, max 1000).',
        },
        next_url: {
          type: 'string',
          description: 'Pagination URL from a previous response next_url.',
        },
      },
    },
  },
  {
    name: 'search_fhir',
    description:
      'Search clinical FHIR R4 resources (labs/Observation, ' +
      'DiagnosticReport, Condition, MedicationRequest, AllergyIntolerance, ' +
      'Immunization, DocumentReference, etc.).',
    annotations: READ_ONLY,
    inputSchema: {
      type: 'object',
      properties: {
        resource: {
          type: 'string',
          enum: FHIR_RESOURCES,
          description:
            'FHIR R4 resource type (required unless next_url is provided).',
        },
        params: {
          type: 'object',
          additionalProperties: {type: 'string'},
          description:
            'Optional FHIR search parameters ' +
            '(e.g. {"category": "laboratory", "_count": "50"}).',
        },
        next_url: {
          type: 'string',
          description: 'Pagination URL from a previous FHIR bundle next link.',
        },
      },
    },
  },
]

function b64url(bytes: Uint8Array): string {
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function randomToken(bytes: number): string {
  return b64url(crypto.getRandomValues(new Uint8Array(bytes)))
}

async function pkceChallenge(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(verifier),
  )
  return b64url(new Uint8Array(digest))
}

function needsFhirAud(scopes: string): boolean {
  return scopes
    .split(/\s+/)
    .some(s => s === 'launch/patient' || /^patient\/[A-Z][A-Za-z]+\./.test(s))
}

function stateKey(state: string): string {
  return `guava:state:${state}`
}

function tokenKey(grantId: string): string {
  return `guava:token:${grantId}`
}

function validateNextUrl(
  apiUrl: string,
  nextUrl: string,
  allowedPath: string,
  allowPrefix = false,
): string {
  const base = new URL(apiUrl)
  const parsed = new URL(nextUrl)
  if (parsed.origin !== base.origin) {
    throw new Error('next_url origin does not match Guava API origin')
  }
  const basePath = base.pathname.replace(/\/+$/, '')
  const expected = `${basePath}${allowedPath}`
  const pathOk = allowPrefix
    ? parsed.pathname === expected || parsed.pathname.startsWith(`${expected}/`)
    : parsed.pathname === expected
  if (!pathOk) {
    throw new Error('next_url path does not match endpoint')
  }
  return parsed.toString()
}

function clamp(value: unknown, fallback: number, max: number): number {
  const n = typeof value === 'number' ? Math.trunc(value) : fallback
  return Math.max(1, Math.min(max, Number.isFinite(n) ? n : fallback))
}

function nextLinkOf(
  links?: {relation?: string; url?: string}[],
): string | null {
  return links?.find(l => l.relation === 'next')?.url ?? null
}

export async function startGuavaAuth<TAuthRequest>(
  config: GuavaConfig,
  authRequest: TAuthRequest,
): Promise<Response> {
  const state = randomToken(24)
  const codeVerifier = randomToken(32)
  const codeChallenge = await pkceChallenge(codeVerifier)

  const params = new URLSearchParams({
    client_id: config.clientId,
    client_secret: config.clientSecret,
    response_type: 'code',
    code_challenge: codeChallenge,
    code_challenge_method: 'S256',
    scope: config.scopes,
    state,
    redirect_uri: config.redirectUri,
  })
  if (needsFhirAud(config.scopes)) {
    params.set('aud', `${config.apiUrl}/fhir/R4`)
  }

  const parRes = await fetch(`${config.apiUrl}/oauth/par`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
    },
    body: params,
  })
  if (!parRes.ok) {
    const detail = await parRes.text().catch(() => '')
    throw new Error(
      `Guava PAR failed (HTTP ${parRes.status}): ${detail.slice(0, 300)}`,
    )
  }

  const par = (await parRes.json()) as {request_uri?: string}
  if (!par.request_uri) {
    throw new Error('Guava PAR response missing request_uri')
  }

  const pending: GuavaPendingAuth<TAuthRequest> = {authRequest, codeVerifier}
  await config.kv.put(stateKey(state), JSON.stringify(pending), {
    expirationTtl: STATE_TTL_SECONDS,
  })

  const url = `${AUTHORIZE_URL}?${new URLSearchParams({
    client_id: config.clientId,
    request_uri: par.request_uri,
  })}`
  return Response.redirect(url, 302)
}

export async function finishGuavaAuth<TAuthRequest>(
  request: Request,
  config: GuavaConfig,
): Promise<{
  authRequest: TAuthRequest
  userId: string
  props: GuavaGrantProps
  metadata: Record<string, unknown>
}> {
  const url = new URL(request.url)
  const error = url.searchParams.get('error')
  if (error) {
    const desc = url.searchParams.get('error_description')
    throw new Error(
      desc
        ? `Guava OAuth error (${error}): ${desc}`
        : `Guava OAuth error: ${error}`,
    )
  }

  const code = url.searchParams.get('code')
  const state = url.searchParams.get('state')
  if (!code || !state) {
    throw new Error('Missing code or state in Guava callback')
  }

  const rawPending = await config.kv.get(stateKey(state))
  if (!rawPending) {
    throw new Error('Invalid or expired OAuth state')
  }
  await config.kv.delete(stateKey(state))
  const {authRequest, codeVerifier} = JSON.parse(
    rawPending,
  ) as GuavaPendingAuth<TAuthRequest>

  const tokenRes = await fetch(`${config.apiUrl}/oauth/token`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
    },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      code_verifier: codeVerifier,
      client_id: config.clientId,
      client_secret: config.clientSecret,
      redirect_uri: config.redirectUri,
    }),
  })
  if (!tokenRes.ok) {
    const detail = await tokenRes.text().catch(() => '')
    const msg = `Guava token exchange failed (HTTP ${tokenRes.status})`
    throw new Error(`${msg}: ${detail.slice(0, 300)}`)
  }

  const body = (await tokenRes.json()) as {
    access_token?: string
    refresh_token?: string
    expires_in?: number
    scope?: string
    patient?: string
  }
  if (!body.access_token) {
    throw new Error('Guava token response missing access_token')
  }

  const guavaGrantId = crypto.randomUUID()
  const record: GuavaTokenRecord = {
    access_token: body.access_token,
    refresh_token: body.refresh_token,
    expires_at: Date.now() + (body.expires_in ?? 3600) * 1000,
    scope: body.scope,
    patient: body.patient,
  }
  await config.kv.put(tokenKey(guavaGrantId), JSON.stringify(record), {
    expirationTtl: TOKEN_TTL_SECONDS,
  })

  return {
    authRequest,
    userId: body.patient ?? guavaGrantId,
    props: {guavaGrantId},
    metadata: {
      ...(body.patient ? {patient: body.patient} : {}),
      ...(body.scope ? {scope: body.scope} : {}),
    },
  }
}

async function readToken(
  kv: KVNamespace,
  grantId: string,
): Promise<GuavaTokenRecord> {
  const raw = await kv.get(tokenKey(grantId))
  if (!raw) throw new Error('Guava session expired; reconnect in Gemini.')
  return JSON.parse(raw) as GuavaTokenRecord
}

async function refreshToken(
  config: GuavaConfig,
  grantId: string,
  record: GuavaTokenRecord,
): Promise<GuavaTokenRecord> {
  const existing = inFlightRefreshes.get(grantId)
  if (existing) return existing

  const promise = (async () => {
    if (!record.refresh_token) {
      throw new Error(
        'Guava token expired with no refresh token; reconnect in Gemini.',
      )
    }
    const res = await fetch(`${config.apiUrl}/oauth/token`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
      },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: record.refresh_token,
        client_id: config.clientId,
        client_secret: config.clientSecret,
      }),
    })
    if (!res.ok) {
      const detail = await res.text().catch(() => '')
      const msg = `Guava token refresh failed (HTTP ${res.status})`
      throw new Error(`${msg}: ${detail.slice(0, 300)}`)
    }

    const body = (await res.json()) as {
      access_token?: string
      refresh_token?: string
      expires_in?: number
      scope?: string
      patient?: string
    }
    if (!body.access_token) {
      throw new Error('Guava refresh response missing access_token')
    }

    const updated: GuavaTokenRecord = {
      access_token: body.access_token,
      refresh_token: body.refresh_token ?? record.refresh_token,
      expires_at: Date.now() + (body.expires_in ?? 3600) * 1000,
      scope: body.scope ?? record.scope,
      patient: body.patient ?? record.patient,
    }
    // Guava rotates refresh tokens on every refresh; persist before use.
    await config.kv.put(tokenKey(grantId), JSON.stringify(updated), {
      expirationTtl: TOKEN_TTL_SECONDS,
    })
    return updated
  })()

  inFlightRefreshes.set(grantId, promise)
  try {
    return await promise
  } finally {
    inFlightRefreshes.delete(grantId)
  }
}

async function getValidToken(
  config: GuavaConfig,
  grantId: string,
): Promise<GuavaTokenRecord> {
  const record = await readToken(config.kv, grantId)
  if (Date.now() >= record.expires_at - REFRESH_BUFFER_MS) {
    return refreshToken(config, grantId, record)
  }
  return record
}

async function guavaFetch<T>(
  config: GuavaConfig,
  grantId: string,
  url: string,
  init: RequestInit = {},
): Promise<T> {
  let token = await getValidToken(config, grantId)
  const send = () => {
    const headers = new Headers(init.headers)
    headers.set('Authorization', `Bearer ${token.access_token}`)
    headers.set('Accept', 'application/json')
    return fetch(url, {...init, headers})
  }

  let res = await send()
  if (res.status === 401) {
    await res.body?.cancel()
    const latest = await readToken(config.kv, grantId)
    token =
      latest.access_token !== token.access_token
        ? latest
        : await refreshToken(config, grantId, latest)
    res = await send()
  }

  if (!res.ok) {
    const detail = await res.text().catch(() => '')
    throw new Error(
      `Guava API error (HTTP ${res.status}): ${detail.slice(0, 300)}`,
    )
  }
  return res.json() as Promise<T>
}

function buildTimeParams(
  args: Record<string, unknown>,
  defaultLimit: number,
  maxLimit: number,
): URLSearchParams {
  const params = new URLSearchParams()
  if (typeof args.start_time === 'string' && args.start_time) {
    params.set('start_time', args.start_time)
  }
  if (typeof args.end_time === 'string' && args.end_time) {
    params.set('end_time', args.end_time)
  }
  params.set('_count', String(clamp(args.limit, defaultLimit, maxLimit)))
  return params
}

async function searchResource(
  config: GuavaConfig,
  grantId: string,
  path: string,
  args: Record<string, unknown>,
  defaultLimit: number,
  maxLimit: number,
  extra?: Record<string, string>,
): Promise<GuavaSearchResponse> {
  if (typeof args.next_url === 'string' && args.next_url) {
    const url = validateNextUrl(config.apiUrl, args.next_url, path)
    return guavaFetch<GuavaSearchResponse>(config, grantId, url, {
      method: 'POST',
    })
  }
  const params = buildTimeParams(args, defaultLimit, maxLimit)
  if (extra) {
    for (const [k, v] of Object.entries(extra)) params.set(k, v)
  }
  return guavaFetch<GuavaSearchResponse>(
    config,
    grantId,
    `${config.apiUrl}${path}`,
    {
      method: 'POST',
      headers: {'Content-Type': 'application/x-www-form-urlencoded'},
      body: params,
    },
  )
}

async function callTool(
  config: GuavaConfig,
  grantId: string,
  name: string,
  args: Record<string, unknown>,
): Promise<unknown> {
  if (name === 'get_profile') {
    const me = await guavaFetch<Record<string, unknown>>(
      config,
      grantId,
      `${config.apiUrl}/v1/me`,
    )
    const token = await readToken(config.kv, grantId)
    return {
      ...me,
      patient: token.patient ?? null,
      scope: token.scope ?? null,
    }
  }

  if (name === 'get_sleep') {
    const res = await searchResource(
      config,
      grantId,
      '/v1/sleep/_search',
      args,
      100,
      1000,
    )
    const includeStages = args.include_stages === true
    const entries = (res.entries ?? []).map(entry => {
      if (includeStages) return entry
      const {stages: _, ...summary} = entry
      return summary
    })
    return {entries, next_url: nextLinkOf(res.link)}
  }

  if (name === 'get_activities') {
    const res = await searchResource(
      config,
      grantId,
      '/v1/activities/_search',
      args,
      100,
      1000,
    )
    return {entries: res.entries ?? [], next_url: nextLinkOf(res.link)}
  }

  if (name === 'get_metrics') {
    if (typeof args.next_url === 'string' && args.next_url) {
      const res = await searchResource(
        config,
        grantId,
        '/v1/metrics/_search',
        args,
        200,
        10000,
      )
      return {entries: res.entries ?? [], next_url: nextLinkOf(res.link)}
    }
    const types = Array.isArray(args.types)
      ? [
          ...new Set(
            args.types.filter((t): t is string => typeof t === 'string'),
          ),
        ]
      : []
    if (types.length === 0) {
      throw new Error('types must be a non-empty array of metric types')
    }
    const invalid = types.filter(t => !METRIC_SET.has(t))
    if (invalid.length > 0) {
      throw new Error(`Unsupported metric type(s): ${invalid.join(', ')}`)
    }

    // Guava requires high-volume metric types to be queried alone.
    const highVol = types.filter(t => HIGH_VOLUME_METRICS.has(t))
    const lowVol = types.filter(t => !HIGH_VOLUME_METRICS.has(t))
    const batches: string[][] = [
      ...highVol.map(t => [t]),
      ...(lowVol.length > 0 ? [lowVol] : []),
    ]
    if (batches.length === 1) {
      const res = await searchResource(
        config,
        grantId,
        '/v1/metrics/_search',
        args,
        200,
        10000,
        {types: batches[0].join(',')},
      )
      return {entries: res.entries ?? [], next_url: nextLinkOf(res.link)}
    }

    const results = await Promise.all(
      batches.map(async batch => {
        const res = await searchResource(
          config,
          grantId,
          '/v1/metrics/_search',
          args,
          200,
          10000,
          {types: batch.join(',')},
        )
        return {
          types: batch,
          entries: res.entries ?? [],
          next_url: nextLinkOf(res.link),
        }
      }),
    )
    return {batches: results}
  }

  if (name === 'get_nutrition') {
    const res = await searchResource(
      config,
      grantId,
      '/v1/nutrition/_search',
      args,
      100,
      1000,
    )
    return {entries: res.entries ?? [], next_url: nextLinkOf(res.link)}
  }

  if (name === 'get_water') {
    const res = await searchResource(
      config,
      grantId,
      '/v1/water/_search',
      args,
      100,
      1000,
    )
    return {entries: res.entries ?? [], next_url: nextLinkOf(res.link)}
  }

  if (name === 'search_fhir') {
    if (typeof args.next_url === 'string' && args.next_url) {
      const url = validateNextUrl(
        config.apiUrl,
        args.next_url,
        '/fhir/R4',
        true,
      )
      return guavaFetch<unknown>(config, grantId, url, {method: 'GET'})
    }
    const resource = typeof args.resource === 'string' ? args.resource : ''
    if (!FHIR_SET.has(resource)) {
      throw new Error(`Unsupported FHIR resource: ${resource || '(empty)'}`)
    }
    const params = new URLSearchParams()
    if (args.params && typeof args.params === 'object') {
      for (const [k, v] of Object.entries(
        args.params as Record<string, unknown>,
      )) {
        if (typeof v === 'string') params.set(k, v)
      }
    }
    return guavaFetch<unknown>(
      config,
      grantId,
      `${config.apiUrl}/fhir/R4/${resource}/_search`,
      {
        method: 'POST',
        headers: {'Content-Type': 'application/x-www-form-urlencoded'},
        body: params,
      },
    )
  }

  throw new Error(`Unknown tool: ${name}`)
}

export async function proxyGuava(
  request: Request,
  config: GuavaConfig,
  props: unknown,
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
      serverInfo: {
        name: 'Guava',
        version: '1',
        icons: [
          {
            src: 'https://guava.mcp.dmit.ro/favicon.ico',
            mimeType: 'image/png',
            sizes: ['180x180'],
          },
        ],
      },
      capabilities: {tools: {}},
    })
  if (method === 'ping') return reply({})
  if (method === 'tools/list') return reply({tools: TOOLS})
  if (method === 'tools/call' && typeof params?.name === 'string') {
    const grantId =
      props &&
      typeof props === 'object' &&
      typeof (props as Partial<GuavaGrantProps>).guavaGrantId === 'string'
        ? (props as GuavaGrantProps).guavaGrantId
        : ''
    if (!grantId) {
      return reply({
        isError: true,
        content: [
          {
            type: 'text',
            text: 'Missing Guava session; reconnect Guava in Gemini.',
          },
        ],
      })
    }
    try {
      const result = await callTool(
        config,
        grantId,
        params.name,
        params.arguments ?? {},
      )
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
    error: {code: -32601, message: 'Unsupported Guava method or tool'},
  })
}
