# Broker security notes

The broker is the only component that should hold long-lived provider
credentials. OpenCode hosts point their provider `baseURL` at
`/proxy/<provider>` and authenticate with a host token.

## Trust boundaries

- **Hosts** hold a host token, not provider keys. The token is scoped to a host
  name, provider allowlist, model allowlist, and rate limits.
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
- Provider and model allowlists are checked before forwarding.
- Request rate limits per host and per host/provider pair.
- Fixed upstream per provider. There is no user-supplied upstream URL, so the
  proxy is not a general SSRF primitive.
- Path segments containing `..` or encoded traversal (`%2e`, `%2f`, `%5c`) are
  rejected.
- Hop-by-hop and client auth headers are stripped; the broker injects the real
  credential. Redirects are not followed.
- Request bodies are capped at 32 MB; responses stream.
- Provider/model/status/latency are written to `broker_requests`.
- OpenAI OAuth rotated refresh tokens are persisted in a `0600` OAuth cache.
- Optional AES-256-GCM encryption for providers, hosts, and the OAuth cache.
- Optional TLS and client-certificate mTLS; Unix socket mode creates a `0600`
  socket.

## Tested adversary cases

- Invalid host token -> `401`.
- Non-admin host calling an admin endpoint -> `403`.
- Host not allowed to use a provider -> `403`.
- Model outside the host/provider allowlist -> `403`.
- Disabled host -> `401`.
- Rotated host token invalidates the old token immediately.
- OpenAI OAuth refresh request, account-id extraction, required headers, and
  rotated refresh-token persistence.
- Encoded path traversal patterns are rejected by the path check.
- Per-host/provider rate window enforcement.
- Audit records are written and visible to admin.
- mTLS rejects clients without a certificate and accepts clients signed by the
  configured CA.

## Residual risks

- OpenCode's provider transport does not present client certificates, so
  host-runtime mTLS currently needs a local TLS-terminating proxy. The broker
  and admin CLI support mTLS directly.
- The proxy inspects the JSON `model` field but does not deeply validate the
  request body. Providers still enforce their own schemas.
- Header smuggling is mitigated by rebuilding the header map and stripping
  hop-by-hop headers, but a dedicated adversarial pass should try duplicate and
  unusual headers.
- A compromised host token can use every provider/model allowed to that host
  until the token is disabled or rotated.
- The OpenAI ChatGPT backend is undocumented and can change; the implementation
  follows the Codex client wire format.
