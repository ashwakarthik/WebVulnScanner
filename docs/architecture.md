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

## Local target registration

Registration is a disabled-by-default, loopback-only development capability. It calls `TargetPolicy` but never an outbound client. Accepted records store only canonical origin plus self-attestation metadata; rejected business attempts create minimal controlled audit events.

## Registration UI (Phase 5)

`frontend/src/components/TargetRegistrationForm.jsx` submits to `POST /api/targets/register` through `frontend/src/api/targets.js`. The operator token is kept in React component state only, cleared after a successful registration, and never written to storage, Vite environment settings, or logs. Success, duplicate (`409`), rejection, and loading states are explicit. The backend guard, target policy, audit minimization, and disabled-by-default configuration are unchanged; successful registration does not start a scan.
