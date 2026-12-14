# mcp.dmit.ro

Personal proxy for MCP servers that reject Gemini's OAuth callback, require
API keys or use an incompatible protocol version.

## Direct connections

These work in Gemini without the proxy.

- Cloudflare Observability — `https://observability.mcp.cloudflare.com/mcp`
- Interactive Brokers — `https://api.ibkr.com/v1/api/mcp-public`

## Proxied connections

```sh
npm install
./scripts/deploy.ts
```

Set each required Worker secret with `npx wrangler secret put NAME`. Then
connect the URL in Gemini and sign in through Cloudflare Access.

- `https://guava.mcp.dmit.ro` — `GUAVA_CLIENT_SECRET` (federated Guava OAuth
  2.1 with PAR + PKCE; each user authenticates with their own Guava account)
- `https://gurkerl.mcp.dmit.ro` — first deployment opens browser login
- `https://shop.mcp.dmit.ro` — guest product and store search
- `https://nomads.mcp.dmit.ro` — `NOMADS_USERNAME`,
  [`NOMADS_KEY`](https://nomads.com/settings), and `RELAY_SERVICE_ACCOUNT`
  (invokes the private Go relay in `relay/` via `./scripts/deploy-relay.ts`)
- `https://github.mcp.dmit.ro` —
  [create a read-only token](https://github.com/settings/personal-access-tokens/new?name=Gemini+MCP&contents=read&issues=read&pull_requests=read)
  for selected repositories and save it as `GITHUB_MCP_TOKEN`
- `https://matrix.mcp.dmit.ro` — `MATRIX_ACCESS_TOKEN`,
  `MATRIX_CF_ACCESS_CLIENT_ID`, and `MATRIX_CF_ACCESS_CLIENT_SECRET`
  (connects to Tuwunel on `outpost` via `https://matrix.dmit.ro`)
