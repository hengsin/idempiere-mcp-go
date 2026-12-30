# Architecture

`idempiere-mcp-go` is a standalone, zero-dependency Go 1.24 MCP server that exposes any compatible [iDempiere REST](https://github.com/bxservice/idempiere-rest) instance over both stateless Streamable HTTP and local `stdio`.

## Components

| Component | Files | Key Details |
|---|---|---|
| **Config & Target Modes** | [`internal/config/config.go`](internal/config/config.go), [`internal/target/resolver.go`](internal/target/resolver.go) | Supports `single` (`IDEMPIERE_REST_URL`), `allowlist` (`MCP_TARGETS` → `/t/{alias}/mcp`), and opt-in `dynamic` (`MCP_ALLOW_DYNAMIC_TARGET=true` → `?target=https://...`). Dynamic mode enforces HTTPS-only, disables redirects/proxies, and blocks loopback, RFC 1918, link-local / cloud metadata (`169.254.169.254`), CGNAT, ULA, and IPv4-mapped IPv6 addresses at socket connect time. |
| **REST Client** | [`internal/rest/client.go`](internal/rest/client.go) | Wraps iDempiere REST v1 CRUD, OpenAPI YAML, binary/attachment, and chunked-upload calls plus `/auth/tokens` (POST/PUT), `/auth/roles`, `/auth/organizations`, `/auth/warehouses`, `/auth/language`, `/auth/refresh`, and `/auth/logout`. |
| **State Stores** | [`internal/store/store.go`](internal/store/store.go), [`internal/store/memory.go`](internal/store/memory.go), [`internal/store/firestore.go`](internal/store/firestore.go) | Thread-safe in-memory store (default) plus a zero-dependency Cloud Firestore REST v1 store for Cloud Run multi-instance deployments using atomic read/write transactions for single-use authorization codes and the GCP metadata server token endpoint. |
| **OAuth 2.1 Server** | [`internal/oauth/crypto.go`](internal/oauth/crypto.go), [`internal/oauth/metadata.go`](internal/oauth/metadata.go), [`internal/oauth/html.go`](internal/oauth/html.go), [`internal/oauth/handler.go`](internal/oauth/handler.go) | RFC 9728 / RFC 8414 metadata, stateless HMAC-SHA256 RFC 7591 DCR (`mcp1.*`), PKCE `S256`, XSS-hardened CSP-nonce login & cascading Tenant/Role/Org/Warehouse/Language consent UI, AEAD AES-256-GCM sealed stateless refresh tokens (`rt1.*`) encapsulating `{target, clientId, userId, restRefreshToken}`, and RFC 7009 revocation. |
| **Stateless MCP Core (85 tools + 2 resources)** | [`internal/mcp/protocol.go`](internal/mcp/protocol.go), [`internal/mcp/tools.go`](internal/mcp/tools.go), [`internal/mcp/executor.go`](internal/mcp/executor.go), [`internal/mcp/resources.go`](internal/mcp/resources.go), [`internal/mcp/utils.go`](internal/mcp/utils.go), [`internal/mcp/server.go`](internal/mcp/server.go) | Strictly implements stateless **`2026-07-28`** (`server/discover`, `resultType: "complete"`, SEP-2243 header checks). Rejects legacy `initialize` with `-32022`. Omits the 3 legacy auth tools and `_authorization_bearer` / `_authorization_bearer_token`. Uniformly propagates downstream REST `401` responses to HTTP `401` + `WWW-Authenticate`. |
| **Dual Transports & Cloud Run** | [`internal/mcp/http.go`](internal/mcp/http.go), [`internal/mcp/stdio.go`](internal/mcp/stdio.go), [`cmd/idempiere-mcp/main.go`](cmd/idempiere-mcp/main.go), [`Dockerfile`](Dockerfile), [`README.md`](README.md), [`.env.example`](.env.example) | HTTP mode serves both `/mcp` and `/mcp/` (and `/t/{alias}/mcp` / `/t/{alias}/mcp/`) with no `301` redirects, returns `405` on `GET`/`DELETE`, and `202` on notifications. Local `stdio` mode (`-transport stdio`) logs strictly to `stderr` and is the only mode that permits local file paths for attachments/chunks (HTTP mode accepts base64 only and blocks remote URL fetching). |

## Target Resolver Modes

`target.Resolver` supports three backend resolution modes behind a single interface:

| Mode | Config Env Var | Resolver Method | Endpoint & OAuth Wiring |
|---|---|---|---|
| **Single** (default) | `IDEMPIERE_REST_URL` | `ResolveSingle` | `/mcp` (and `/mcp/`), root `/.well-known/*` and `/oauth/*` |
| **Named Allowlist** | `MCP_TARGETS` (JSON `alias -> url`) | `ResolveByAlias` | `/t/{alias}/mcp` (and `/t/{alias}/mcp/`), isolated per-alias `/.well-known/*` and `/t/{alias}/oauth/*` |
| **Dynamic** (opt-in) | `MCP_ALLOW_DYNAMIC_TARGET=true` | `ResolveDynamic` | `/mcp?target=https://...` (or entered on the OAuth login form if omitted). Target is shown on the Login/Consent UI and bound into the pending flow, auth code, and AES-256-GCM sealed refresh token. |

`ResolveFromParams(alias, dynamicParam)` resolves in priority order:

1. Route alias (`/t/{alias}/...`)
2. Dynamic query parameter (`?target=https://...`)
3. Default single URL (`IDEMPIERE_REST_URL`)

### Dynamic Mode SSRF Controls

- `ValidateDynamicURL`: enforces `https://` (unless dev-only `MCP_ALLOW_INSECURE_DYNAMIC_HTTP=true`), rejects userinfo, query parameters, fragments, `localhost` / `*.localhost` / `*.internal`, and literal private or reserved IP addresses.
- `newSSRFSafeTransport` + `IsBlockedAddr`: bypasses HTTP proxies (`Proxy: nil`), disables redirects (`http.ErrUseLastResponse`), and re-checks the resolved IP inside `net.Dialer.Control` at socket connect time (blocking unspecified, loopback, RFC 1918 private, `169.254.0.0/16` link-local/cloud metadata, CGNAT, multicast, `fc00::/7`, `fe80::/10`, and IPv4-mapped IPv6 equivalents) to defend against DNS rebinding.

## Protocol & Security Boundaries

- **Stateless MCP `2026-07-28` only:** No server-side session state, no SSE streams, no `2025-11-25` stateful `initialize` handshake, and no `_authorization_bearer` / `_authorization_bearer_token` argument fallback.
- **OAuth 2.1 token binding:** Issued `access_token` values are native iDempiere REST JWTs (zero extra introspection hops). Issued `refresh_token` values (`rt1.*`) are AES-256-GCM sealed envelopes containing `{targetAlias, targetBaseUrl, targetDynamic, restRefreshToken, clientId, userId}`, keeping refresh stateless across instances and preventing tokens issued for one target from being refreshed against another.
- **Ephemeral secret protection:** Pre-auth REST tokens stored inside `PendingAuthFlow` and issued token bundles inside `AuthCodeRecord` are AES-256-GCM encrypted at rest using domain-separated keys derived from `MCP_OAUTH_SECRET`.
- **Attachment & upload safety:** HTTP mode accepts base64-encoded content only (rejecting local filesystem paths and remote URLs). Local `stdio` mode additionally allows local file paths and `file://` URIs for the local user's convenience.
