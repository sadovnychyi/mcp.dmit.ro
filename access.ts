interface AccessUser {
  email: string
  sub: string
}

interface JwkWithKid extends JsonWebKey {
  kid: string
}

const JWKS_TTL_MS = 3600_000
const jwksCache = new Map<string, {keys: JwkWithKid[]; fetchedAt: number}>()

const decodeBase64Url = (input: string): Uint8Array<ArrayBuffer> => {
  const padded = input
    .replace(/-/g, '+')
    .replace(/_/g, '/')
    .padEnd(Math.ceil(input.length / 4) * 4, '=')
  return Uint8Array.from(atob(padded), c => c.charCodeAt(0))
}

async function getJwk(
  teamDomain: string,
  kid: string,
): Promise<JwkWithKid | undefined> {
  const entry = jwksCache.get(teamDomain)
  if (entry && Date.now() - entry.fetchedAt < JWKS_TTL_MS) {
    const cached = entry.keys.find(k => k.kid === kid)
    if (cached) return cached
  }

  const res = await fetch(`https://${teamDomain}/cdn-cgi/access/certs`)
  if (!res.ok) throw new Error(`Access certs fetch failed: HTTP ${res.status}`)
  const {keys} = (await res.json()) as {keys: JwkWithKid[]}
  jwksCache.set(teamDomain, {keys, fetchedAt: Date.now()})
  return keys.find(k => k.kid === kid)
}

export async function verifyAccessJwt(
  token: string,
  team: string,
  aud: string,
): Promise<AccessUser | null> {
  const parts = token.split('.')
  if (parts.length !== 3) return null

  const teamDomain = team.includes('.') ? team : `${team}.cloudflareaccess.com`
  let header: {alg?: string; kid?: string}
  let payload: {
    iss?: string
    aud?: string | string[]
    exp?: number
    nbf?: number
    email?: string
    sub?: string
  }
  let signature: Uint8Array<ArrayBuffer>
  try {
    const dec = new TextDecoder()
    header = JSON.parse(dec.decode(decodeBase64Url(parts[0])))
    payload = JSON.parse(dec.decode(decodeBase64Url(parts[1])))
    signature = decodeBase64Url(parts[2])
  } catch {
    return null
  }

  const now = Math.floor(Date.now() / 1000)
  const audiences = Array.isArray(payload.aud) ? payload.aud : [payload.aud]
  if (
    header.alg !== 'RS256' ||
    !header.kid ||
    payload.iss !== `https://${teamDomain}` ||
    !audiences.includes(aud) ||
    !payload.exp ||
    payload.exp <= now ||
    (payload.nbf && payload.nbf > now)
  ) {
    return null
  }

  const jwk = await getJwk(teamDomain, header.kid)
  if (!jwk) return null

  const key = await crypto.subtle.importKey(
    'jwk',
    jwk,
    {name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256'},
    false,
    ['verify'],
  )
  const valid = await crypto.subtle.verify(
    'RSASSA-PKCS1-v1_5',
    key,
    signature,
    new TextEncoder().encode(`${parts[0]}.${parts[1]}`),
  )
  if (!valid || !payload.sub) return null
  return {email: payload.email ?? payload.sub, sub: payload.sub}
}
