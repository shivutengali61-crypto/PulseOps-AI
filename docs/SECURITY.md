# PulseOps AI — Security Controls

- **SSRF Protection:** Outbound endpoint registration and live probes validate URL schemes (`http`/`https` only), block metadata hostnames (`metadata.google.internal`), and reject loopback, private, link-local, multicast, and reserved IPs unless explicitly opted in for local testing via `ALLOW_PRIVATE_MONITOR_TARGETS=true`.
- **TLS Verification:** Outbound `httpx` probes always enforce `verify=True` and never disable certificate verification.
- **Encryption at Rest:** Registered endpoint authorization headers are encrypted using Fernet (`AES-128-CBC + HMAC-SHA256`) before persistence.
- **Tamper-Evident Audit Chain:** Every sensitive action appends an `AuditLog` entry linked via `prev_hash` and `entry_hash = SHA-256(prev_hash | canonical_payload)`. `GET /api/v1/security/audit/verify` recomputes the full chain from genesis.
- **Authentication & RBAC:** Passwords hashed with `bcrypt` (12 rounds). API keys stored strictly as SHA-256 digests and shown in plaintext only once at creation. Protected write endpoints enforce JWT or API-key authentication and role checks (`viewer`, `analyst`, `admin`).
- **Prompt-Injection Defense:** Gemini requests send API keys strictly in `x-goog-api-key` headers, redact secrets before egress, isolate untrusted telemetry in random nonce-delimited envelopes, and validate JSON responses with Pydantic before storage.
- **SQL Injection Boundary:** 100% SQLAlchemy 2.0 parameterized ORM queries.
- **Security Headers & Rate Limiting:** Every response sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `X-Request-ID`, and sliding-window rate-limit headers.
- **OAuth 2.0 Sign-In (Google & GitHub):** Uses Authorization Code flow with RFC 7636 PKCE (`S256`), single-use 256-bit CSRF `state` stored in Redis/memory (`pop_json`), verified-email enforcement, least-privilege `viewer` role for newly created accounts, and URL fragment (`#oauth_token=`) delivery so tokens never appear in server query logs or `Referer` headers. Accounts with TOTP MFA enabled are blocked from silent SSO bypass (`MFA_REQUIRED`).
- **Crawler DNS Verification:** Reverse + forward DNS lookups for claimed Googlebot/Bingbot traffic run off the event loop via `asyncio.to_thread` with a bounded 10-minute TTL cache.
