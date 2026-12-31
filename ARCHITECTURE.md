# Architecture

`idempiere-mcp-go` is a standalone, zero-dependency Go 1.24 MCP server that exposes any compatible [iDempiere REST](https://github.com/bxservice/idempiere-rest) instance over both stateless Streamable HTTP and local `stdio`.

## Components

| Component | Files | Key Details |
|---|---|---|
| **Config & Target Modes** | [`internal/config/config.go`](internal/config/config.go), [`internal/target/resolver.go`](internal/target/resolver.go) | Supports `single` (`IDEMPIERE_REST_URL`), `allowlist` (`MCP_TARGETS` → `/t/{alias}/mcp`), and opt-in `dynamic` (`MCP_ALLOW_DYNAMIC_TARGET=true` → `?target=https://...`). Dynamic mode enforces HTTPS-only, disables redirects/proxies, and blocks loopback, RFC 1918, link-local / cloud metadata (`169.254.169.254`), CGNAT, ULA, and IPv4-mapped IPv6 addresses at socket connect time. |
| **REST Client** | [`internal/rest/client.go`](internal/rest/client.go) | Wraps iDempiere REST v1 CRUD, OpenAPI YAML, binary/attachment, and chunked-upload calls plus `/auth/tokens` (POST/PUT), `/auth/roles`, `/auth/organizations`, `/auth/warehouses`, `/auth/language`, `/auth/refresh`, and `/auth/logout`. |
| **State Stores** | [`internal/store/store.go`](internal/store/store.go), [`internal/store/memory.go`](internal/store/memory.go), [`internal/store/firestore.go`](internal/store/firestore.go) | Thread-safe in-memory store (default) plus a zero-dependency Cloud Firestore REST v1 store for Cloud Run multi-instance deployments using atomic read/write transactions for single-use authorization codes and the GCP metadata server token endpoint. |
| **OAuth 2.1 Server** | [`internal/oauth/crypto.go`](internal/oauth/crypto.go), [`internal/oauth/metadata.go`](internal/oauth/metadata.go), [`internal/oauth/html.go`](internal/oauth/html.go), [`internal/oauth/handler.go`](internal/oauth/handler.go) | RFC 9728 / RFC 8414 metadata, stateless HMAC-SHA256 RFC 7591 DCR (`mcp1.*`), PKCE `S256`, RFC 8707 `resource` binding, XSS-hardened CSP-nonce login & cascading Tenant/Role/Org/Warehouse/Language consent UI, AEAD AES-256-GCM sealed stateless refresh tokens (`rt1.*`) and dynamic-mode sealed access tokens (`at1.*`), trusted-proxy-aware client IP rate limiting (`MCP_TRUST_PROXY_HOPS`), and RFC 7009 revocation. |
| **Stateless MCP Core (85 tools + 2 resources)** | [`internal/mcp/protocol.go`](internal/mcp/protocol.go), [`internal/mcp/tools.go`](internal/mcp/tools.go), [`internal/mcp/executor.go`](internal/mcp/executor.go), [`internal/mcp/resources.go`](internal/mcp/resources.go), [`internal/mcp/utils.go`](internal/mcp/utils.go), [`internal/mcp/server.go`](internal/mcp/server.go) | Strictly implements stateless **`2026-07-28`** (`server/discover`, `resultType: "complete"`, SEP-2243 header checks). Rejects legacy `initialize` with `-32022`. Omits the 3 legacy auth tools and `_authorization_bearer` / `_authorization_bearer_token`. Uniformly propagates downstream REST `401` responses to HTTP `401` + `WWW-Authenticate`. |
| **Dual Transports & Cloud Run** | [`internal/mcp/http.go`](internal/mcp/http.go), [`internal/mcp/stdio.go`](internal/mcp/stdio.go), [`cmd/idempiere-mcp/main.go`](cmd/idempiere-mcp/main.go), [`Dockerfile`](Dockerfile), [`README.md`](README.md), [`.env.example`](.env.example) | HTTP mode serves both `/mcp` and `/mcp/` (and `/t/{alias}/mcp` / `/t/{alias}/mcp/`) with no `301` redirects, returns `405` on `GET`/`DELETE`, `413` on oversized bodies, and `202` on notifications. Local `stdio` mode (`-transport stdio`) logs strictly to `stderr` and is the only mode that permits local file paths for attachments/chunks (capped at 32 MiB; HTTP mode accepts base64 only and blocks remote URL fetching). |

## Target Resolver Modes

`target.Resolver` supports three backend resolution modes behind a single interface:

| Mode | Config Env Var | Resolver Method | Endpoint & OAuth Wiring |
|---|---|---|---|
| **Single** (default) | `IDEMPIERE_REST_URL` | `ResolveSingle` | `/mcp` (and `/mcp/`), root `/.well-known/*` and `/oauth/*` |
| **Named Allowlist** | `MCP_TARGETS` (JSON `alias -> url`) | `ResolveByAlias` | `/t/{alias}/mcp` (and `/t/{alias}/mcp/`), isolated per-alias `/.well-known/*` and `/t/{alias}/oauth/*` |
| **Dynamic** (opt-in) | `MCP_ALLOW_DYNAMIC_TARGET=true` | `ResolveDynamic` | `/mcp?target=https://...` (or entered on the OAuth login form if omitted). Target is shown on the Login/Consent UI and cryptographically bound into the pending flow, auth code, AES-256-GCM sealed dynamic access token (`at1.*`), and sealed refresh token (`rt1.*`). |

`ResolveFromParams(alias, dynamicParam)` resolves in priority order:

1. Route alias (`/t/{alias}/...`)
2. Dynamic query parameter (`?target=https://...`)
3. Default single URL (`IDEMPIERE_REST_URL`)

*(In dynamic OAuth mode, presenting an `at1.*` sealed access token on `POST /mcp` automatically unseals and re-validates its bound target URL even when `?target=` is omitted, and rejects cross-target replay with HTTP `401` if a different `?target=` is supplied.)*

### Dynamic Mode SSRF Controls

- `ValidateDynamicURL` / `ValidateDynamicURLWithPorts`: enforces `https://` (unless dev-only `MCP_ALLOW_INSECURE_DYNAMIC_HTTP=true`), validates ports and optional `MCP_DYNAMIC_ALLOWED_PORTS`, rejects userinfo, query parameters, fragments, `localhost` / `*.localhost` / `*.internal` / `*.local` (including trailing-dot FQDNs), and literal private or reserved IP addresses.
- `newSSRFSafeTransport` + `IsBlockedAddr`: bypasses HTTP proxies (`Proxy: nil`), disables redirects (`http.ErrUseLastResponse`), and re-checks the resolved IP inside `net.Dialer.Control` at socket connect time (blocking unspecified, loopback, RFC 1918 private, `169.254.0.0/16` link-local/cloud metadata, CGNAT, multicast, `fc00::/7`, `fe80::/10`, NAT64 `64:ff9b::/96` & `64:ff9b:1::/48`, Teredo `2001::/32`, 6to4 `2002::/16`, and IPv4-mapped IPv6 equivalents) to defend against DNS rebinding.

## Protocol & Security Boundaries

- **Stateless MCP `2026-07-28` only:** No server-side session state, no SSE streams, no `2025-11-25` stateful `initialize` handshake, and no `_authorization_bearer` / `_authorization_bearer_token` argument fallback.
- **OAuth 2.1 token binding:** In `single` and `allowlist` modes, issued `access_token` values are native iDempiere REST JWTs (zero extra introspection hops). In `dynamic` mode, issued OAuth `access_token` values are AES-256-GCM sealed (`at1.*`) to cryptographically bind the REST JWT to its validated target URL and prevent cross-target replay (static raw REST JWTs with `?target=` continue to pass through). Issued `refresh_token` values (`rt1.*`) are AES-256-GCM sealed envelopes containing `{targetAlias, targetBaseUrl, targetDynamic, restRefreshToken, mcpClientId, clientId, userId}`, keeping refresh stateless across instances and bound to both the target and OAuth client.
- **Ephemeral secret & DoS protection:** Pre-auth REST tokens stored inside `PendingAuthFlow` and issued token bundles inside `AuthCodeRecord` are AES-256-GCM encrypted at rest using domain-separated keys derived from `MCP_OAUTH_SECRET`. The in-memory state store enforces bounded capacity caps (10,000 active flows, codes, and rate-limit buckets), and `X-Forwarded-*` headers are ignored unless `MCP_TRUST_PROXY_HOPS > 0`.
- **Attachment & upload safety:** HTTP mode accepts base64-encoded content only (rejecting local filesystem paths and remote URLs). Local `stdio` mode additionally allows local file paths and `file://` URIs (capped at 32 MiB) for the local user's convenience.
