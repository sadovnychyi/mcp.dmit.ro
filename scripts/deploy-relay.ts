#!/usr/bin/env node
import {execFileSync} from 'node:child_process'
import {resolve} from 'node:path'

process.chdir(resolve(import.meta.dirname, '..'))

const project = process.env.GCP_PROJECT ?? 'sadovnychyi'
const region = process.env.GCP_REGION ?? 'us-central1'
const service = process.env.RELAY_SERVICE ?? 'relay'

execFileSync(
  'gcloud',
  [
    'run',
    'deploy',
    service,
    '--source=relay',
    `--project=${project}`,
    `--billing-project=${project}`,
    `--region=${region}`,
    '--no-allow-unauthenticated',
    '--min-instances=0',
    '--max-instances=1',
    '--memory=128Mi',
    '--cpu=1',
    '--cpu-throttling',
    '--timeout=30',
    '--quiet',
  ],
  {stdio: 'inherit'},
)
