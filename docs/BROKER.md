# Broker security notes

The broker is the only component that should hold long-lived provider
credentials. OpenCode hosts point their provider `baseURL` at
`/proxy/<provider>` and authenticate with a host token.

The broker is always on. The daemon starts it unconditionally (there is no
`enabled` flag), and on first boot it creates an empty `broker-hosts.json` so
providers and hosts can be added from the console before any host exists. The
only supported exception is the developer-only `kongchi host config
--auth-from-default` fallback, which copies credentials into a local host
profile and is not for production.

## Trust boundaries

- **Hosts** hold a host token, not provider keys. The token is scoped to a host
  name, provider allowlist, model allowlist, and rate limits. The daemon's
  managed host uses a broker host named `kongchi-managed`.
- **Provider credentials and OAuth refresh tokens** stay in the broker's
  `0600` providers file (optionally AES-256-GCM encrypted).
- **Admin token** (or a host marked `admin: true`) can disable/rotate hosts and
  inspect providers/requests.
- **TLS** protects the transport; client-certificate mTLS is optional for
  callers that can present certificates.

## Controls

- Constant-time comparison for the admin token; host tokens are looked up by
  map.
- Disable and rotate take effect immediately; a disabled host gets `401`.
- Provider and model allowlists are checked before forwarding. When an
  allowlist is configured, the body must be a JSON object with one
  unambiguous string `model`; ambiguous bodies are rejected rather than
  forwarded.
- Request rate limits per host and per host/provider pair.
- Fixed upstream per provider. There is no user-supplied upstream URL, so the
  proxy is not a general SSRF primitive. Provider and token URLs must use
  `https` unless they target loopback, and must not embed credentials.
- Path segments containing `..` or encoded traversal (`%2e`, `%2f`, `%5c`),
  literal backslashes, and encoded control characters in the path or query are
  rejected.
- Methods outside `GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS` are rejected.
- Hop-by-hop headers, headers named by `Connection`/`Proxy-Connection`, client
  auth headers, and `x-kongchi-*` headers are stripped; the broker injects the
  real credential. Redirects are not followed.
- Request bodies are capped at 32 MB; responses stream.
- Provider/model/status/latency are written to `broker_requests`. Audit records
  never contain credentials or host tokens.
- OpenAI OAuth rotated refresh tokens are persisted in a `0600` OAuth cache.
  Refreshes are single-flight per provider so a burst of agents cannot race a
  rotating refresh token, and a slow writer cannot persist an older snapshot.
- Optional AES-256-GCM encryption for providers, hosts, and the OAuth cache.
  Secret files are written through a random `create_new` temp file, so a
  predictable temp path or symlink cannot redirect the write.
- Optional TLS and client-certificate mTLS; Unix socket mode creates a `0600`
  socket.
- Providers and hosts can be changed at runtime from the console. Changes are
  validated, persisted atomically, then applied to the live broker; there is no
  restart step and no partially-written provider file.
- The managed OpenCode child runs with a cleared environment plus an explicit
  allowlist (`PATH`, locale, `HOME`, `OPENCODE_*`). Its config and log are
  created `0600`; the host directory is `0700`.

## Tested adversary cases

- Invalid host token -> `401`; unauthenticated callers cannot enumerate
  provider names (both unknown and known providers return `401` before auth).
- Non-admin host calling an admin endpoint -> `403`.
- Host not allowed to use a provider -> `403`.
- Model outside the host/provider allowlist -> `403`.
- Model policy bypass attempts (`model` as a number/array/empty string,
  duplicate `model` keys, trailing concatenated JSON, non-object bodies,
  oversized model strings) -> `400`.
- Disabled host -> `401`.
- Rotated host token invalidates the old token immediately.
- OpenAI OAuth refresh request, account-id extraction, required headers, and
  rotated refresh-token persistence.
- Eight concurrent requests with an expired token produce exactly one refresh;
  a zero `expires_in` is clamped so the second request reuses the token.
- Encoded path traversal (`%2e%2e`, `%2f`, `%5c`), literal backslashes, and
  encoded CR/LF/NUL in the path or query are rejected.
- Headers named by `Connection` and `x-kongchi-*` headers do not reach the
  upstream.
- `TRACE` is rejected with `405`.
- Admin cannot assign an unknown provider name -> `400`.
- Secret-file writes ignore a predictable temp-path symlink and stay `0600`.
- The daemon control plane rejects a non-loopback `Host` before routing, so
  DNS rebinding cannot reach `/api/v1/*` or MCP.
- Managed OpenCode starts with a cleared environment and only the required
  allowlisted variables.
- Provider URLs with `file:`/`ftp:`, embedded credentials, or plain `http` to a
  non-loopback host are rejected at startup.
- Audit records are written and visible to admin, and do not contain
  credentials or host tokens.
- mTLS rejects clients without a certificate and accepts clients signed by the
  configured CA.
- **Live end-to-end:** `kongchi host config --broker-url` generated a host whose
  provider `baseURL` pointed at the broker and whose OpenCode API key was the
  host token. A real `opencode serve` host through the broker reached DeepSeek
  and returned `KONGCHI_PROBE_OK`; the provider key never entered the host
  config, and the broker audit recorded `host-a`/`deepseek`/`deepseek-flash`
  with status `200`.

## Residual risks

- OpenCode's provider transport does not present client certificates, so
  host-runtime mTLS currently needs a local TLS-terminating proxy. The broker
  and admin CLI support mTLS directly.
- Model policy is fail-closed when configured: endpoints that legitimately send
  no `model` (for example `GET /models`) still pass with an empty body, but a
  non-empty body without a single string `model` is denied. This is deliberate,
  but it means a future endpoint that carries the model elsewhere would need a
  policy update.
- The proxy inspects only the top-level JSON `model` field. It does not validate
  the rest of the request body; providers still enforce their own schemas.
- Header smuggling is covered for hop-by-hop, `Connection`-named, and
  `x-kongchi-*` headers. A dedicated fuzzing pass over duplicate and unusual
  header names is still worthwhile.
- A compromised host token can use every provider/model allowed to that host
  until the token is disabled or rotated. There is no failed-auth lockout; the
  default bind is loopback and the socket is `0600`.
- Each proxied request buffers up to 32 MB in memory. With many concurrent
  agents this is bounded per request but should be measured before raising the
  cap.
- The OpenAI ChatGPT backend is undocumented and can change; the implementation
  follows the Codex client wire format.
