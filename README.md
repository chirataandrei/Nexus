# Nexus Gateway

[![CI](https://github.com/chirataandrei/Nexus/actions/workflows/ci.yml/badge.svg)](https://github.com/chirataandrei/Nexus/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Go Reference](https://pkg.go.dev/badge/github.com/chirataandrei/Nexus/sdk.svg)](https://pkg.go.dev/github.com/chirataandrei/Nexus/sdk)

A reverse proxy that sits between AI agents and the LLM APIs and internal tools they call. Written in Go with only the standard library.

It does four things:

- **Identity.** Agents never hold API keys. Each one trades a pre-shared secret for a short-lived signed token tied to one task and a set of scopes.
- **Budgets.** Per-agent daily spend and per-task token limits, checked before the request goes out. Spend is read from the `usage` field of each response.
- **Audit.** Every request goes into an append-only, hash-chained ledger whose head is periodically signed, so edits, deletions and full rewrites are detectable.
- **MCP.** It recognizes Model Context Protocol traffic, so a `tools/call` can need its own scope (`read_email` allowed, `delete_email` not). Tools without one are refused.

Operators can suspend an agent or revoke a single token at any time.

## Quick start

Requires Go 1.22+.

```bash
make demo      # a hijacked agent with and without Nexus, in the browser
make test-all  # gateway + SDK tests
make run       # gateway on :8080 with configs/config.json
```

`make run` needs the real API keys in the environment (`OPENAI_API_KEY` and `ANTHROPIC_API_KEY` with the default config) and won't start without them. Remove the upstreams you don't use.

The demo runs the same scripted agent twice, side by side: once calling fake services directly with the company's key, once through a real gateway. A malicious email tells it to delete the mailbox, leak its credential and loop. A second page (`/steps`) goes through each mechanism and shows the raw requests.

## Using it

Register an agent and an admin token:

```bash
go run ./cmd/nexus-agentctl -agent-id agent-demo-1 -gen-secret -scopes llm:openai:invoke
# prints the secret once on stderr and an entry for configs/agents.json

go run ./cmd/nexus-agentctl -gen-admin-token
# prints the token and the admin_token_sha256 for configs/config.json
```

The committed `admin_token_sha256` belongs to a throwaway token, so replace it.

Get a token and call an upstream through the gateway:

```bash
TOKEN=$(curl -s -X POST localhost:8080/nexus/identity/token \
  -d '{"agent_id":"agent-demo-1","secret":"...","task_id":"task-1"}' | jq -r .token)

curl localhost:8080/v1/openai/models -H "Authorization: Bearer $TOKEN"
```

From Go, the [SDK](sdk/README.md) handles the token for you:

```go
client := nexussdk.New("http://localhost:8080", "agent-demo-1", secret, "task-1")
resp, err := client.Do(req)
```

### Endpoints

| Endpoint | Auth | |
|---|---|---|
| `POST /nexus/identity/token` | agent secret | issue a token |
| `POST /nexus/control/suspend`, `/resume` | admin | kill switch for an agent |
| `POST /nexus/control/revoke` | admin | block one token by `jti` |
| `GET /nexus/control/suspended` | admin | list suspended agents |
| `GET, POST /nexus/finops/policies` | admin | read or change budgets (in memory) |
| `GET /nexus/finops/usage` | admin | spend per agent today |
| `GET /nexus/finops/dashboard` | none | HTML page; paste the admin token in it |
| `GET /nexus/compliance/verify` | none | re-check the ledger and anchors |
| everything else | agent token | routed to an upstream by path prefix |

The default config routes `/v1/openai`, `/v1/anthropic` and `/v1/internal` (see `configs/config.json`).

### Upstream API keys

Each upstream names the environment variable that holds its key:

```json
{ "name": "anthropic", "api_key_env": "ANTHROPIC_API_KEY", "api_key_header": "x-api-key", ... }
```

`api_key_header` defaults to `Authorization`, sent as `Bearer <key>`; any other header gets the bare key. The gateway removes `Authorization`, `X-Api-Key` and `Cookie` from every agent request before adding its own key, so the upstream never sees the agent's token. An upstream without `api_key_env` gets no credentials.

## How it works

A request goes through: parse body, match route, check the token, reserve budget, write the audit record, swap the token for the real API key, forward, record spend, write the response record.

**Tokens** are Ed25519-signed JWTs. They use SPIFFE IDs but aren't standard JWT-SVIDs, which need an `aud` claim and don't allow EdDSA; only this gateway reads them. They carry `sub = spiffe://<trust-domain>/agent/<id>/task/<task>`, a `kid`, a unique `jti`, and 5 minutes of life by default (24h at most). An agent can ask for fewer scopes than its `allowed_scopes`, never more. The signing key is a 0600 file; to rotate it, replace the file and put the old public key (`nexus-agentctl -show-pubkey old.json`) in `identity_retired_keys_file` until old tokens expire.

Secrets are stored as salted PBKDF2-SHA256 (600k iterations). Failed logins are limited per IP (20/min) and per agent+IP (5/min), and an unknown agent costs as much as a wrong secret.

**Budgets** live in memory. Each in-flight request reserves `max_cost_per_request_usd`, so a burst of parallel requests can't go over the daily budget. A test fires 500 at once and checks exactly `budget / cost` get through. If you don't set it, the gateway reserves `min(budget, $1)`, which is safe but allows fewer requests in flight. `max_tokens_per_task` stops a task stuck in a loop.

**The ledger** is a JSONL file. Each record holds the hash of the previous one and is fsynced before the request continues; concurrent writers share one fsync. A hash chain alone can be rewritten end to end, so every 100 records or 60 seconds the head is signed with a separate key and appended to an anchors file (and logged). On startup the gateway verifies both and refuses to start if they don't match. Suspensions and revocations are replayed from the ledger, so they survive restarts.

By default the ledger is fail-closed: if the request record can't be written, the gateway answers `503` and doesn't forward anything. Set `compliance_fail_closed: false` to prefer availability.

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for what this does and doesn't protect against, and [docs/MCP.md](docs/MCP.md) for tool scopes.

## Performance

`make bench` runs 50 workers for 10 s per scenario against a local fake upstream. Rounded results of several runs on an Apple M4 laptop:

| scenario | req/s | p50 | p99 |
|---|---|---|---|
| direct, no gateway | 170k | 0.24 ms | 1.0 ms |
| gateway, proxy + parse | 77k | 0.56 ms | 1.8 ms |
| + token check | 54k | 0.80 ms | 2.6 ms |
| + budgets | 53k | 0.83 ms | 2.6 ms |
| + ledger, 50 workers | 670 | 80 ms | 116 ms |
| same, 200 workers | 740 | 290 ms | 460 ms |

Without the ledger, the gateway adds about 0.6 ms at this load. With it, the disk sets the pace: macOS `fsync` flushes the drive cache, which takes several milliseconds, and results vary from run to run. Group commit made the ledger about 5x faster than one `fsync` per record (128 req/s on the same machine).

## Limitations

- One process. Budgets, suspensions and revocations aren't shared between instances.
- Tokens are bearer tokens (no mTLS or DPoP), so a stolen one works until it expires or is revoked.
- No TLS; run it behind a TLS proxy. `X-Forwarded-For` is ignored, so per-IP limits see the proxy's address unless it's the direct peer.
- Keys are local files, not an HSM.
- Records after the last anchor are protected by the hash chain only. Nothing is purged after the retention period.
- MCP support covers the HTTP transports only and doesn't implement the protocol itself. JSON-RPC batches are rejected because scopes are checked per call.

## Layout

```
cmd/nexus-gateway        the server: startup, wiring, endpoint list
cmd/nexus-agentctl       agent entries, admin tokens, public keys
cmd/nexus-bench          benchmark (make bench)
cmd/nexus-demo           interactive browser demo (make demo)

internal/proxy           the request pipeline, routing, forwarding
internal/parser, mcp     request metadata, MCP recognition
internal/identity        tokens, agent registry, validator, rate limits
internal/finops          budgets, spend, dashboard
internal/usage           token counts from provider responses
internal/audit           where the proxy reports events; stdout log
internal/compliance      the ledger: records, hash chain, signed anchors
internal/control         kill switch: suspend, resume, revoke
internal/config          configuration file
internal/keystore        key files
internal/admin           admin token check
internal/httpjson        helpers for the /nexus/ endpoints

tests/                   all tests, one directory per package
tests/gateway, demo      the same, against the real programs
tests/mcp-e2e            the official MCP Go SDK through the gateway (make test-mcp, Go 1.25+)
sdk/                     Go client, separate module
```

[docs/CODUL_EXPLICAT.md](docs/CODUL_EXPLICAT.md) explains every file (in Romanian).

`go.work` ties the gateway and SDK modules together so `go test ./... ./sdk/...` works from the root. The SDK doesn't import anything from `internal/`.

Fuzz targets: `FuzzParse` (parser), `FuzzVerify` and `FuzzVerifySecret` (identity). CI runs them briefly, along with the tests under `-race`.
