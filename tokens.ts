import {DurableObject} from 'cloudflare:workers'

export interface OAuthTokenRecord {
  access_token: string
  refresh_token?: string
  expires_at: number
  client_id?: string
  scope?: string
  patient?: string
}

export interface OAuthRefreshConfig {
  tokenUrl: string
  clientId?: string
  clientSecret?: string
  userAgent?: string
  missingMessage: string
  errorPrefix: string
  kvSeedKey?: string
}

interface TokenStoreEnv {
  OAUTH_KV?: KVNamespace
}

const REFRESH_BUFFER_MS = 5 * 60_000

function needsRefresh(
  record: OAuthTokenRecord,
  failedAccessToken?: string,
): boolean {
  return (
    (failedAccessToken !== undefined &&
      record.access_token === failedAccessToken) ||
    Date.now() >= record.expires_at - REFRESH_BUFFER_MS
  )
}

// Single-writer OAuth token store per upstream grant so concurrent requests
// across Worker isolates share one in-flight refresh and never reuse a rotated
// refresh token.
export class OAuthTokenStore extends DurableObject<TokenStoreEnv> {
  private seeding: Promise<OAuthTokenRecord> | null = null
  private refreshing: Promise<OAuthTokenRecord> | null = null

  async save(record: OAuthTokenRecord): Promise<void> {
    await this.ctx.storage.put('token', record)
  }

  async getToken(
    config: OAuthRefreshConfig,
    failedAccessToken?: string,
  ): Promise<OAuthTokenRecord> {
    if (this.refreshing) return this.refreshing
    const record = await this.load(config)
    if (!needsRefresh(record, failedAccessToken)) return record
    return this.refresh(config, failedAccessToken)
  }

  private async load(config: OAuthRefreshConfig): Promise<OAuthTokenRecord> {
    const existing = await this.ctx.storage.get<OAuthTokenRecord>('token')
    if (existing) return existing
    const seedKey = config.kvSeedKey
    if (!seedKey || !this.env.OAUTH_KV) {
      throw new Error(config.missingMessage)
    }
    if (this.seeding) return this.seeding
    const promise = (async () => {
      const again = await this.ctx.storage.get<OAuthTokenRecord>('token')
      if (again) return again
      const raw = await this.env.OAUTH_KV?.get(seedKey)
      if (!raw) throw new Error(config.missingMessage)
      const parsed = JSON.parse(raw) as OAuthTokenRecord
      await this.ctx.storage.put('token', parsed)
      await this.ctx.storage.put('seeded', raw)
      return parsed
    })()
    this.seeding = promise
    try {
      return await promise
    } finally {
      if (this.seeding === promise) this.seeding = null
    }
  }

  private async refresh(
    config: OAuthRefreshConfig,
    failedAccessToken?: string,
  ): Promise<OAuthTokenRecord> {
    if (this.refreshing) return this.refreshing
    const promise = this.doRefresh(config, failedAccessToken)
    this.refreshing = promise
    try {
      return await promise
    } finally {
      if (this.refreshing === promise) this.refreshing = null
    }
  }

  private async doRefresh(
    config: OAuthRefreshConfig,
    failedAccessToken?: string,
  ): Promise<OAuthTokenRecord> {
    const record = await this.load(config)
    if (!needsRefresh(record, failedAccessToken)) return record
    if (!record.refresh_token) {
      throw new Error(`${config.errorPrefix}: missing refresh token`)
    }
    const clientId = config.clientId ?? record.client_id
    if (!clientId) {
      throw new Error(`${config.errorPrefix}: missing client_id`)
    }

    const params = new URLSearchParams({
      grant_type: 'refresh_token',
      refresh_token: record.refresh_token,
      client_id: clientId,
    })
    if (config.clientSecret) {
      params.set('client_secret', config.clientSecret)
    }
    const headers: Record<string, string> = {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
    }
    if (config.userAgent) {
      headers['User-Agent'] = config.userAgent
    }

    const res = await fetch(config.tokenUrl, {
      method: 'POST',
      headers,
      body: params,
    })
    if (!res.ok) {
      // Allow re-uploading a fresh token to KV (e.g. gurkerl-login.ts) to
      // recover a revoked/expired refresh token without clearing DO storage.
      if (
        (res.status === 400 || res.status === 401) &&
        config.kvSeedKey &&
        this.env.OAUTH_KV
      ) {
        const raw = await this.env.OAUTH_KV.get(config.kvSeedKey)
        const lastSeeded = await this.ctx.storage.get<string>('seeded')
        if (raw && raw !== lastSeeded) {
          await res.body?.cancel()
          const reseeded = JSON.parse(raw) as OAuthTokenRecord
          await this.ctx.storage.put('token', reseeded)
          await this.ctx.storage.put('seeded', raw)
          return needsRefresh(reseeded) ? this.doRefresh(config) : reseeded
        }
      }
      const detail = await res.text().catch(() => '')
      const suffix = detail ? `: ${detail.slice(0, 300)}` : ''
      throw new Error(`${config.errorPrefix} (HTTP ${res.status})${suffix}`)
    }

    const body = (await res.json()) as {
      access_token?: string
      refresh_token?: string
      expires_in?: number
      scope?: string
      patient?: string
    }
    if (!body.access_token) {
      throw new Error(`${config.errorPrefix}: response missing access_token`)
    }

    const updated: OAuthTokenRecord = {
      ...record,
      access_token: body.access_token,
      refresh_token: body.refresh_token ?? record.refresh_token,
      expires_at: Date.now() + (body.expires_in ?? 3600) * 1000,
      scope: body.scope ?? record.scope,
      patient: body.patient ?? record.patient,
    }
    // Persist rotated refresh token before returning so concurrent or
    // subsequent callers never reuse the previous refresh token.
    await this.ctx.storage.put('token', updated)
    return updated
  }
}
