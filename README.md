# idempiere-mcp-go

Standalone, zero-dependency Go implementation of the [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) server for any compatible [iDempiere REST](https://github.com/bxservice/idempiere-rest) instance.

## Key Features

- **Latest Stateless MCP Protocol Only (`2026-07-28`)** — Implements `server/discover`, `tools/list`, `tools/call`, `resources/list`, `resources/read`, and SEP-2243 header validation (`Mcp-Protocol-Version`, `Mcp-Method`, `Mcp-Name`). No legacy `2025-11-25` stateful `initialize` handshake and no `_authorization_bearer` / `_authorization_bearer_token` argument fallback.
- **Full OAuth 2.1 Support (HTTP Mode)** — Built-in RFC 9728 Protected Resource Metadata, RFC 8414 Authorization Server Metadata, RFC 7591 Dynamic Client Registration (stateless HMAC-SHA256 signed `client_id`), PKCE `S256`, iDempiere password login + Tenant/Role/Organization/Warehouse/Language consent UI, AEAD AES-256-GCM stateless refresh tokens, and RFC 7009 token revocation.
- **Static Bearer & External OIDC Pass-Through** — Any valid `Authorization: Bearer <token>` (including static REST Auth Tokens or external OIDC JWTs validated by `idempiere-rest`'s `MOIDCService`) works directly. Downstream HTTP `401` responses propagate back as HTTP `401` + `WWW-Authenticate` to trigger client token refresh.
- **85 Operational MCP Tools + 2 Metadata Resources** — Covers Models, Windows & Tabs, Views, Processes & Reports, Server Jobs, Schedulers, Workflows, Info Windows, File Uploads, Server Nodes & Logs, System Caches, Charts, Status Lines, Menu Tree, References, and Batch Execution. (The 3 legacy token-creation/auth tools are omitted in favor of OAuth 2.1 / Bearer headers.)
- **Dual Transport** — Stateless Streamable HTTP (for Google Cloud Run, Docker, or self-hosted web deployments) and `stdio` (for local IDE/CLI MCP clients). Both `/mcp` and `/mcp/` work without `301` redirects.
- **Three Target Modes (`TargetResolver`)** — `single` (default), `allowlist` (`/t/<alias>/mcp`), and opt-in `dynamic` (`?target=https://...` with strict SSRF protection).
- **Zero External Dependencies** — Built solely on the Go standard library (static binary, tiny distroless Docker image, fast Cloud Run cold starts).
- **Cloud Run Ready** — Includes `Dockerfile`, `PORT` support, graceful shutdown, and an optional zero-dependency Cloud Firestore REST `StateStore` for multi-instance / scale-to-zero OAuth 2.1 flows.

See [ARCHITECTURE.md](ARCHITECTURE.md) for the component breakdown, target resolver design, SSRF controls, and security boundaries.

## Target Modes

| Mode | Configuration | MCP Endpoint |
|---|---|---|
| **Single** (default) | `IDEMPIERE_REST_URL=https://erp.acme.com/api/v1` | `https://mcp.acme.com/mcp` |
| **Allowlist** | `MCP_TARGETS='{"prod":"https://erp.acme.com/api/v1","uat":"https://uat.acme.com/api/v1"}'` | `https://mcp.acme.com/t/prod/mcp`<br>`https://mcp.acme.com/t/uat/mcp` |
| **Dynamic** (opt-in) | `MCP_ALLOW_DYNAMIC_TARGET=true` | `https://mcp.example.com/mcp?target=https://erp.example.com/api/v1` *(or entered on login page)* |

In `dynamic` mode, outbound connections enforce HTTPS-only, optional port allowlisting (`MCP_DYNAMIC_ALLOWED_PORTS`), disable redirects, bypass HTTP proxies, and block loopback, RFC 1918 private, link-local / cloud metadata (`169.254.169.254`), CGNAT, ULA, NAT64, 6to4, Teredo, and IPv4-mapped IPv6 addresses at socket connect time (protecting against DNS rebinding and SSRF). OAuth 2.1 access tokens minted in dynamic mode are AES-256-GCM sealed (`at1.*`) to bind each token cryptographically to its validated target URL.

## Quick Start

### Build

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o idempiere-mcp ./cmd/idempiere-mcp
```

### Run (HTTP Server — Single Target)

```bash
export IDEMPIERE_REST_URL=https://erp.example.com/api/v1
export MCP_OAUTH_SECRET="$(openssl rand -base64 32)"
./idempiere-mcp
```

### Run (HTTP Server — Named Allowlist)

```bash
export MCP_TARGETS='{"prod":"https://erp.example.com/api/v1","uat":"https://uat.example.com/api/v1"}'
export MCP_OAUTH_SECRET="$(openssl rand -base64 32)"
./idempiere-mcp
```

### Run (Local `stdio` Mode)

```bash
IDEMPIERE_REST_URL=http://localhost:8080/api/v1 \
IDEMPIERE_REST_TOKEN=<static-rest-token> \
./idempiere-mcp -transport stdio
```

Logs are written strictly to `stderr`, keeping `stdout` clean for JSON-RPC. Local file paths (and `file://` URIs) for attachment/upload tools are enabled **only** in `stdio` mode (capped at 32 MiB); HTTP mode accepts only base64-encoded content (and rejects remote URL fetching).

## Deploy to Google Cloud Run

1. Enable Firestore (Native mode) and create a TTL policy on the `expiresAt` field of your OAuth collection (default: `idempiere_mcp_oauth`).
2. Store a strong random `MCP_OAUTH_SECRET` in Secret Manager.
3. Deploy:

```bash
gcloud run deploy idempiere-mcp \
  --source . \
  --allow-unauthenticated \
  --set-env-vars "IDEMPIERE_REST_URL=https://erp.example.com/api/v1,MCP_TRUST_PROXY_HOPS=1,MCP_STATE_STORE=firestore,FIRESTORE_PROJECT_ID=YOUR_PROJECT_ID" \
  --set-secrets "MCP_OAUTH_SECRET=idempiere-mcp-oauth-secret:latest"
```

*(For public multi-target deployments, omit `IDEMPIERE_REST_URL` and set `MCP_ALLOW_DYNAMIC_TARGET=true`. Always set `MCP_PUBLIC_URL` once your Cloud Run URL or custom domain is known.)*

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `MCP_TRANSPORT` | `http` | `http` or `stdio` (also `-transport` flag) |
| `PORT` | `8080` | Listen port in HTTP mode |
| `MCP_PUBLIC_URL` | *(derived)* | Explicit public origin (`scheme://host[:port]`) for OAuth metadata (recommended in production) |
| `MCP_TRUST_PROXY_HOPS` | `0` | Number of trusted reverse-proxy hops in front of the server (set to `1` on Cloud Run so `X-Forwarded-For` / `X-Forwarded-*` are read safely) |
| `IDEMPIERE_REST_URL` | — | Target base URL in `single` / `stdio` mode (e.g. `https://erp.example.com/api/v1`) |
| `MCP_TARGETS` | — | JSON map of `alias -> baseURL` for `allowlist` mode |
| `MCP_ALLOW_DYNAMIC_TARGET` | `false` | Opt-in SSRF-guarded dynamic `?target=https://...` mode |
| `MCP_DYNAMIC_ALLOWED_PORTS` | *(any)* | Optional comma-separated allowed ports for dynamic targets (e.g. `443,8443`) |
| `MCP_ALLOW_INSECURE_DYNAMIC_HTTP` | `false` | Dev-only: allows `http://` and local IPs in dynamic mode |
| `IDEMPIERE_REST_TOKEN` | — | Bearer token for `stdio` mode |
| `MCP_OAUTH_SECRET` | *(ephemeral)* | Secret used to derive DCR HMAC and AES-256-GCM access/refresh/flow keys (required with `firestore`) |
| `MCP_OAUTH_AUTH_CODE_TTL_SECONDS` | `120` | Single-use authorization code lifetime |
| `MCP_OAUTH_FLOW_TTL_SECONDS` | `600` | Pending browser login/consent flow lifetime |
| `MCP_OAUTH_ALLOWED_REDIRECT_SCHEMES` | — | Optional comma-separated native desktop URI schemes for OAuth redirects |
| `MCP_STATE_STORE` | `memory` | `memory` (single-instance, bounded to 10k active flows/codes/buckets) or `firestore` (Cloud Run multi-instance) |
| `FIRESTORE_PROJECT_ID` | `$GOOGLE_CLOUD_PROJECT` | GCP project ID for Firestore state store |
| `FIRESTORE_DATABASE_ID` | `(default)` | Firestore database ID |
| `FIRESTORE_COLLECTION` | `idempiere_mcp_oauth` | Firestore collection for ephemeral OAuth documents |
| `MCP_CORS_ORIGIN` | `*` | `Access-Control-Allow-Origin` value |
| `MCP_HTTP_TIMEOUT_SECONDS` | `60` | Outbound HTTP timeout to `idempiere-rest` |
| `MCP_PRINT_REQUEST` | `false` | Log incoming MCP method and resolved target |

## Endpoints

- `GET /status`, `GET /healthz` — Health check & metadata
- `POST /mcp` (and `/mcp/`) — Stateless MCP `2026-07-28` endpoint (`single` / `dynamic` mode)
- `POST /t/{alias}/mcp` (and `/t/{alias}/mcp/`) — Stateless MCP `2026-07-28` endpoint (`allowlist` mode)
- `GET /.well-known/oauth-protected-resource` — RFC 9728 metadata (also under `/t/{alias}/...` and `/.../{alias}/mcp`)
- `GET /.well-known/oauth-authorization-server` — RFC 8414 metadata (also under `/t/{alias}/...`)
- `POST /oauth/register` — RFC 7591 Dynamic Client Registration (stateless HMAC-signed `client_id`)
- `GET /oauth/authorize` — OAuth 2.1 Authorization Code + PKCE `S256` entry point
- `POST /oauth/login/password` — Authenticate against `POST <target>/auth/tokens`
- `GET /oauth/context` — Cascading Tenant/Role/Org/Warehouse/Language options
- `POST /oauth/consent` — Explicit context authorization (`PUT <target>/auth/tokens`)
- `POST /oauth/token` — `authorization_code` and `refresh_token` grants
- `POST /oauth/revoke` — RFC 7009 token revocation

## Testing

```bash
go vet ./...
go test -race -v ./...
```
