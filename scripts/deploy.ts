#!/usr/bin/env node
import {execFileSync, type StdioOptions} from 'node:child_process'
import {readFileSync} from 'node:fs'
import {resolve} from 'node:path'

process.chdir(resolve(import.meta.dirname, '..'))

const wranglerArgs = ['--yes', '--quiet', 'wrangler']

function run(
  cmd: string,
  args: string[],
  mode: 'capture' | 'inherit' | 'silent' = 'capture',
): string {
  const stdio: StdioOptions =
    mode === 'inherit'
      ? 'inherit'
      : mode === 'silent'
        ? ['ignore', 'pipe', 'ignore']
        : ['ignore', 'pipe', 'inherit']
  return execFileSync(cmd, args, {encoding: 'utf8', stdio})
}

function cfJson<T>(...args: string[]): T {
  return JSON.parse(run('cf', ['-q', ...args], 'silent')) as T
}

const wranglerConfig = JSON.parse(readFileSync('wrangler.json', 'utf8')) as {
  name: string
  routes: {pattern: string}[]
}
const appDomain = `${wranglerConfig.routes[0].pattern}/authorize`

const {auth_domain: cfTeam} = cfJson<{auth_domain: string}>(
  'zero-trust',
  'organization',
  'get',
)

const idps = cfJson<{id: string; type: string}[]>(
  'zero-trust',
  'identity-providers',
  'list',
)
const otpId =
  idps.find(p => p.type === 'onetimepin')?.id ??
  cfJson<{id: string}>(
    'zero-trust',
    'identity-providers',
    'create',
    '--body',
    JSON.stringify({name: 'One-Time PIN', type: 'onetimepin', config: {}}),
  ).id

const apps = cfJson<{domain: string; aud: string}[]>(
  'zero-trust',
  'access',
  'applications',
  'list',
)
let cfAud = apps.find(a => a.domain === appDomain)?.aud
if (!cfAud) {
  const {email} = cfJson<{email: string}>('auth', 'whoami')
  cfAud = cfJson<{aud: string}>(
    'zero-trust',
    'access',
    'applications',
    'create',
    '--body',
    JSON.stringify({
      name: appDomain,
      type: 'self_hosted',
      domain: appDomain,
      session_duration: '24h',
      allowed_idps: [otpId],
      auto_redirect_to_identity: true,
      policies: [
        {name: 'Owner', decision: 'allow', include: [{email: {email}}]},
      ],
    }),
  ).aud
}

try {
  run('npx', [...wranglerArgs, 'whoami'], 'silent')
} catch {
  run('npx', [...wranglerArgs, 'login'], 'inherit')
}

run(
  'npx',
  [
    ...wranglerArgs,
    'deploy',
    '--var',
    `CF_ACCESS_TEAM:${cfTeam}`,
    '--var',
    `CF_ACCESS_AUD:${cfAud}`,
  ],
  'inherit',
)

const kvPattern = new RegExp(`^${wranglerConfig.name}[-_]oauth[-_]kv$`, 'i')
const nsId =
  process.env.OAUTH_KV_ID ??
  (
    JSON.parse(run('npx', [...wranglerArgs, 'kv', 'namespace', 'list'])) as {
      id: string
      title: string
    }[]
  ).find(n => kvPattern.test(n.title))?.id

if (!nsId) {
  throw new Error(
    `Could not find OAUTH_KV namespace for ${wranglerConfig.name}`,
  )
}

try {
  run(
    'npx',
    [
      ...wranglerArgs,
      'kv',
      'key',
      'get',
      `--namespace-id=${nsId}`,
      '--remote',
      'upstream:gurkerl',
    ],
    'silent',
  )
} catch {
  run(
    process.execPath,
    ['scripts/gurkerl-login.ts', '--upload', nsId],
    'inherit',
  )
}
