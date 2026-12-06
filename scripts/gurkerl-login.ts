#!/usr/bin/env node
import {execFileSync, spawn} from 'node:child_process'
import {createHash, randomBytes} from 'node:crypto'
import {chmodSync, writeFileSync} from 'node:fs'
import {createServer} from 'node:http'
import type {AddressInfo} from 'node:net'

const AUTH_SERVER = 'https://identity.gurkerl.at'
const USER_AGENT = 'mcp-dmit-ro/1.0'
const OUT_FILE = '.gurkerl.token.json'
const KV_KEY = 'upstream:gurkerl'

interface CallbackResult {
  code: string | null
  state: string | null
  error: string | null
}

function openBrowser(url: string): void {
  const cmd = process.platform === 'darwin' ? 'open' : 'xdg-open'
  spawn(cmd, [url], {stdio: 'ignore', detached: true}).unref()
}

async function registerClient(
  port: number,
): Promise<{clientId: string; redirectUri: string}> {
  const redirectUri = `http://127.0.0.1:${port}/callback`
  const res = await fetch(`${AUTH_SERVER}/connect/register`, {
    method: 'POST',
    headers: {'Content-Type': 'application/json', 'User-Agent': USER_AGENT},
    body: JSON.stringify({
      client_name: 'mcp-dmit-ro',
      redirect_uris: [redirectUri],
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
    }),
  })
  if (!res.ok) {
    throw new Error(`DCR failed (HTTP ${res.status}): ${await res.text()}`)
  }
  const {client_id: clientId} = (await res.json()) as {client_id: string}
  return {clientId, redirectUri}
}

async function main(): Promise<void> {
  const codeVerifier = randomBytes(48).toString('base64url')
  const codeChallenge = createHash('sha256')
    .update(codeVerifier)
    .digest('base64url')
  const state = randomBytes(24).toString('base64url')

  const {promise: callbackPromise, resolve: resolveCallback} =
    Promise.withResolvers<CallbackResult>()

  const server = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1')
    if (url.pathname !== '/callback') {
      res.writeHead(404).end()
      return
    }
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      Connection: 'close',
    })
    res.end('<h2>Gurkerl login complete. You can close this tab.</h2>')
    resolveCallback({
      code: url.searchParams.get('code'),
      state: url.searchParams.get('state'),
      error: url.searchParams.get('error'),
    })
  })

  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const {port} = server.address() as AddressInfo

  const {clientId, redirectUri} = await registerClient(port)
  const authUrl = `${AUTH_SERVER}/oauth2/authorize?${new URLSearchParams({
    response_type: 'code',
    client_id: clientId,
    redirect_uri: redirectUri,
    scope: 'openid email roles',
    state,
    code_challenge: codeChallenge,
    code_challenge_method: 'S256',
  })}`

  console.log(`Opening browser for Gurkerl login:\n${authUrl}`)
  openBrowser(authUrl)

  const cb = await callbackPromise
  server.close()
  server.closeAllConnections()

  if (cb.error) throw new Error(`OAuth error: ${cb.error}`)
  if (cb.state !== state || !cb.code) {
    throw new Error('Invalid OAuth callback state or code')
  }

  const tokenRes = await fetch(`${AUTH_SERVER}/oauth2/token`, {
    method: 'POST',
    headers: {Accept: 'application/json', 'User-Agent': USER_AGENT},
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code: cb.code,
      redirect_uri: redirectUri,
      client_id: clientId,
      code_verifier: codeVerifier,
    }),
  })
  if (!tokenRes.ok) {
    throw new Error(
      `Token exchange failed (HTTP ${tokenRes.status}): ${await tokenRes.text()}`,
    )
  }
  const token = (await tokenRes.json()) as {
    access_token: string
    refresh_token: string
    expires_in?: number
  }

  const record = {
    client_id: clientId,
    access_token: token.access_token,
    refresh_token: token.refresh_token,
    expires_at: Date.now() + (token.expires_in ?? 3600) * 1000,
  }
  writeFileSync(OUT_FILE, `${JSON.stringify(record, null, 2)}\n`, {mode: 0o600})
  chmodSync(OUT_FILE, 0o600)
  console.log(
    `Saved ${OUT_FILE} (expires_in=${token.expires_in}s, refresh=${Boolean(record.refresh_token)})`,
  )

  const uploadIdx = process.argv.indexOf('--upload')
  if (uploadIdx !== -1) {
    const nsId = process.argv[uploadIdx + 1]
    const target = nsId ? `--namespace-id=${nsId}` : '--binding=OAUTH_KV'
    execFileSync(
      'npx',
      [
        '--yes',
        '--quiet',
        'wrangler',
        'kv',
        'key',
        'put',
        target,
        '--remote',
        KV_KEY,
        `--path=${OUT_FILE}`,
      ],
      {stdio: 'inherit'},
    )
    console.log(`Uploaded ${KV_KEY} to Cloudflare KV.`)
  } else {
    console.log(
      `Upload to KV with:\n  npx wrangler kv key put --binding=OAUTH_KV --remote ${KV_KEY} --path=${OUT_FILE}`,
    )
  }
}

await main()
