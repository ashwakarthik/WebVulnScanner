# Architecture

```text
React + Vite dashboard
        │ native Fetch
        ▼
FastAPI routes ──► services (future) ──► scanner modules (future)
        │                    │
        │                    └── target policy / rate limit / controlled HTTP client
        ▼
SQLAlchemy ──► SQLite
```

## Day 1 components

- `backend/app/main.py`: application setup, lifespan, CORS, and API registration.
- `backend/app/api/routes_health.py`: `GET /api/health`; no target URL is accepted.
- `backend/app/db/`: SQLAlchemy engine, initialization, and placeholder scan record schema.
- `backend/app/core/security.py`: future target and redirect validation policy; not invoked on Day 1.
- `frontend/src/api/health.js`: native Fetch client for the health endpoint.
- `frontend/src/`: dark dashboard shell and visible API status state.

The SQLite database is created during the FastAPI lifespan startup. Scanner execution, target submission, and reports are deferred.

## Redirect control

`RedirectController` follows redirects explicitly rather than enabling automatic redirects. Every resolved destination is validated by `TargetPolicy`, checked against the initial authorized origin (or exact server-side redirect allowlist), then requested through `SafeHttpClient` for a fresh IP-pinned connection.

## Outbound request limits

`SafeHttpClient` applies two process-local controls after `TargetPolicy` validation and before address selection or socket creation:

- `TargetRateLimiter` enforces strict per-origin spacing of `1 / REQUESTS_PER_SECOND` seconds. It has no burst allowance, uses a monotonic clock, and performs its atomic check-and-reserve under a lock that is never held during DNS, connection, or response I/O. State is an LRU-ordered table capped by `MAX_TRACKED_ORIGINS`; idle entries may be evicted, while a full table of still-paced entries fails closed.
- `InFlightLimiter` caps simultaneous outbound requests at `MAX_CONCURRENT_REQUESTS`. A request rejected by the target limiter releases its global slot immediately and performs no I/O.

Every redirect hop is a separate `SafeHttpClient` request and therefore consumes its own slot. Failed connections do not refund the slot, so retries remain paced. Limiter errors carry only a retry hint and a scope (`target`, `global`, or `capacity`); no URL, token, or request content is stored in the error or logged.

These limits are authoritative only for the documented single-process Uvicorn deployment. Running multiple workers, containers, or application instances multiplies the effective budget because each process has independent state; that deployment requires a shared limiter backend. Distributed rate limiting is not implemented. The limiter is constructor-injected so a shared implementation can replace it without changing `SafeHttpClient`.

## Local target registration

Registration is a disabled-by-default, loopback-only development capability. It calls `TargetPolicy` but never an outbound client. Accepted records store only canonical origin plus self-attestation metadata; rejected business attempts create minimal controlled audit events.

## Registration UI (Phase 5)

`frontend/src/components/TargetRegistrationForm.jsx` submits to `POST /api/targets/register` through `frontend/src/api/targets.js`. The operator token is kept in React component state only, cleared after a successful registration, and never written to storage, Vite environment settings, or logs. Success, duplicate (`409`), rejection, and loading states are explicit. The backend guard, target policy, audit minimization, and disabled-by-default configuration are unchanged; successful registration does not start a scan.
