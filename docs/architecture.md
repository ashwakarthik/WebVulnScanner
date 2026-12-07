# Architecture

```text
React + Vite dashboard
        │ native Fetch
        ▼
FastAPI routes ──► services ──► RedirectController ──► SafeHttpClient ──► authorized target
        │                    │
        │                    ├── target policy / rate limit
        │                    └── reconnaissance engine (service-layer; no route yet)
        ▼
SQLAlchemy ──► SQLite
```

## Day 1 components

- `backend/app/main.py`: application setup, lifespan, CORS, and API registration.
- `backend/app/api/routes_health.py`: `GET /api/health`; no target URL is accepted.
- `backend/app/db/`: SQLAlchemy engine, initialization, and placeholder scan record schema.
- `backend/app/core/security.py`: target and redirect validation policy used by registration, redirect control, the safe HTTP client, and reconnaissance.
- `frontend/src/api/health.js`: native Fetch client for the health endpoint.
- `frontend/src/`: dark dashboard shell and visible API status state.

The SQLite database is created during the FastAPI lifespan startup. Scanner execution, findings, and reports remain deferred; local target registration is implemented below.

## Redirect control

`RedirectController` follows redirects explicitly rather than enabling automatic redirects. Every resolved destination is validated by `TargetPolicy`, checked against the initial authorized origin (or exact server-side redirect allowlist), then requested through `SafeHttpClient` for a fresh IP-pinned connection.

## Outbound request limits

`SafeHttpClient` applies two process-local controls after `TargetPolicy` validation and before address selection or socket creation:

- `TargetRateLimiter` enforces strict per-origin spacing of `1 / REQUESTS_PER_SECOND` seconds. It has no burst allowance, uses a monotonic clock, and performs its atomic check-and-reserve under a lock that is never held during DNS, connection, or response I/O. State is an LRU-ordered table capped by `MAX_TRACKED_ORIGINS`; idle entries may be evicted, while a full table of still-paced entries fails closed.
- `InFlightLimiter` caps simultaneous outbound requests at `MAX_CONCURRENT_REQUESTS`. A request rejected by the target limiter releases its global slot immediately and performs no I/O.

Every redirect hop is a separate `SafeHttpClient` request and therefore consumes its own slot. Failed connections do not refund the slot, so retries remain paced. Limiter errors carry only a retry hint and a scope (`target`, `global`, or `capacity`); no URL, token, or request content is stored in the error or logged.

These limits are authoritative only for the documented single-process Uvicorn deployment. Running multiple workers, containers, or application instances multiplies the effective budget because each process has independent state; that deployment requires a shared limiter backend. Distributed rate limiting is not implemented. The limiter is constructor-injected so a shared implementation can replace it without changing `SafeHttpClient`.

## Reconnaissance (Phase 7)

`backend/app/services/reconnaissance.py` implements a bounded, passive, GET-only reconnaissance pass. It is a service-layer capability: no route, authorization acknowledgement, or scan-record integration exists yet. A run validates the initial target with `TargetPolicy`, then requests queued URLs through `RedirectController`, so every hop still passes target validation, DNS/IP pinning, TLS verification, redirect restrictions, response-size limits, and the process-local limiter in `SafeHttpClient`.

The engine records, per successful page, the requested and final URL, redirect chain, status code and reason, content type, redacted response headers, HTML title, literal `Server` / `X-Powered-By` / `<meta name="generator">` fingerprints, and same-origin links. Only `text/html` and `application/xhtml+xml` bodies are parsed; a missing content type is conservatively sniffed for an HTML prefix. Bodies are decoded with a bounded declared charset fallback, parsed with the standard-library `HTMLParser`, and capped at 1,000 raw anchors, 300 title characters, and 200 generator characters. Malformed markup is tolerated and retained partially.

Discovered links are resolved against the final response URL, stripped of fragments, and canonicalized with `TargetPolicy.canonicalize_syntax()`. That method performs syntax validation only: it does not resolve DNS or authorize an address, and any URL selected for a real request is revalidated by `SafeHttpClient` immediately before connecting. Links are kept only when their canonical origin exactly matches the initial recon origin. Cross-origin redirects are still controlled by `RedirectController` and the server-side `ALLOWED_REDIRECT_ORIGINS` allowlist, but a recon run never analyzes the resulting external page; it records `redirect_scope_escape` instead.

A single run is bounded by `RECON_MAX_PAGES`, `RECON_MAX_LINKS_PER_PAGE`, `RECON_MAX_TOTAL_LINKS`, `RECON_MAX_DEPTH`, and a cooperative `RECON_TIME_BUDGET_SECONDS`. The depth counts edges below the initial URL; links found at the maximum depth are recorded but not requested. Page attempts, not just successes, consume the page budget. The time budget is checked between requests and before any limiter wait; an in-flight request can still run to the configured connect/read timeout, so the wall-clock budget is not a hard per-request deadline.

Default pacing is one request per second per origin. When the limiter rejects a hop, `RedirectController` may invoke a caller-supplied waiter, sleep for the limiter's retry hint, and retry that hop once. The recon waiter refuses any wait that would exhaust the remaining time budget, which stops the run with `time_budget`; there is no unbounded retry loop. Page failures are isolated into detail-minimized issue codes such as `target_rejected`, `redirect_rejected`, `redirect_scope_escape`, `rate_limited`, `read_timeout`, `connection_failed`, `response_too_large`, and `request_failed`. Issue records contain only the attempted URL, code, and depth; exception text, headers, and bodies are not copied into them.

Output is expressed as frozen dataclasses with JSON-ready `as_dict()` methods. Response header values are replaced with `[redacted]` when the header name indicates cookies, authorization, tokens, secrets, API keys, sessions, or CSRF. Request headers, request bodies, cookies from the operator, and any response body content are not retained. The engine intentionally ignores `<base>` elements, JavaScript-rendered links, forms, meta refreshes, `robots.txt`, sitemaps, and non-anchor subresources. It does not authenticate, maintain sessions, submit payloads, brute force, or follow links outside the initial origin.

## Local target registration

Registration is a disabled-by-default, loopback-only development capability. It calls `TargetPolicy` but never an outbound client. Accepted records store only canonical origin plus self-attestation metadata; rejected business attempts create minimal controlled audit events.

## Registration UI (Phase 5)

`frontend/src/components/TargetRegistrationForm.jsx` submits to `POST /api/targets/register` through `frontend/src/api/targets.js`. The operator token is kept in React component state only, cleared after a successful registration, and never written to storage, Vite environment settings, or logs. Success, duplicate (`409`), rejection, and loading states are explicit. The backend guard, target policy, audit minimization, and disabled-by-default configuration are unchanged; successful registration does not start a scan.
