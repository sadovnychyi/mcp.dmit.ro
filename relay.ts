export interface RelayConfig {
  url: string
  serviceAccount: string
}

interface ServiceAccount {
  client_email: string
  private_key: string
}

interface CachedToken {
  token: string
  expiresAt: number
}

const TOKEN_ENDPOINT = 'https://oauth2.googleapis.com/token'
const tokenCache = new Map<string, CachedToken>()

function b64url(bytes: Uint8Array): string {
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function b64urlJson(value: unknown): string {
  return b64url(new TextEncoder().encode(JSON.stringify(value)))
}

function pemToDer(pem: string): ArrayBuffer {
  const body = pem
    .replace(/-----BEGIN [^-]+-----/, '')
    .replace(/-----END [^-]+-----/, '')
    .replace(/\s+/g, '')
  const binary = atob(body)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
  return bytes.buffer
}

async function signJwt(
  sa: ServiceAccount,
  audience: string,
  nowSec: number,
): Promise<string> {
  const header = b64urlJson({alg: 'RS256', typ: 'JWT'})
  const payload = b64urlJson({
    iss: sa.client_email,
    sub: sa.client_email,
    aud: TOKEN_ENDPOINT,
    iat: nowSec,
    exp: nowSec + 3600,
    target_audience: audience,
  })
  const key = await crypto.subtle.importKey(
    'pkcs8',
    pemToDer(sa.private_key),
    {name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256'},
    false,
    ['sign'],
  )
  const input = `${header}.${payload}`
  const sig = await crypto.subtle.sign(
    'RSASSA-PKCS1-v1_5',
    key,
    new TextEncoder().encode(input),
  )
  return `${input}.${b64url(new Uint8Array(sig))}`
}

export function clearRelayTokenCache() {
  tokenCache.clear()
}

export async function getGoogleIdToken(
  serviceAccountJson: string,
  audience: string,
): Promise<string> {
  const sa = JSON.parse(serviceAccountJson) as ServiceAccount
  const cacheKey = `${sa.client_email}:${audience}`
  const now = Date.now()
  const cached = tokenCache.get(cacheKey)
  if (cached && cached.expiresAt > now + 300_000) return cached.token

  const assertion = await signJwt(sa, audience, Math.floor(now / 1000))
  const res = await fetch(TOKEN_ENDPOINT, {
    method: 'POST',
    headers: {'content-type': 'application/x-www-form-urlencoded'},
    body: new URLSearchParams({
      grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
      assertion,
    }),
    redirect: 'error',
  })
  if (!res.ok) {
    await res.body?.cancel()
    throw new Error(`Google OIDC token exchange failed (${res.status})`)
  }
  const {id_token: token} = (await res.json()) as {id_token?: string}
  if (!token) throw new Error('Google OIDC response missing id_token')

  let expiresAt = now + 3600_000
  const parts = token.split('.')
  if (parts.length === 3) {
    try {
      const padded = parts[1].replace(/-/g, '+').replace(/_/g, '/')
      const claims = JSON.parse(atob(padded)) as {exp?: number}
      if (typeof claims.exp === 'number') expiresAt = claims.exp * 1000
    } catch {
      // Fall back to default 1-hour lifetime for non-JWT tokens in tests.
    }
  }
  tokenCache.set(cacheKey, {token, expiresAt})
  return token
}
