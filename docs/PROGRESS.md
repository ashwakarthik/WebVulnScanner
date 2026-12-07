# Project progress

## Day 1 — Foundation

- [x] Modular backend and frontend directory layout
- [x] FastAPI application and health-route source
- [x] SQLite / SQLAlchemy initialization source
- [x] React + Vite dashboard source and API health client
- [x] Target-safety policy foundation, disabled local-lab mode
- [x] Documentation and contributor guardrails
- [x] Install approved pinned backend and frontend dependencies
- [x] Execute backend tests, lint checks, production build, and local runtime verification

## Phase 5 — Local target registration UI

- [x] Initialize local Git repository and commit the pre-Phase-5 baseline
- [x] Connect the React registration form to `POST /api/targets/register`
- [x] Require explicit authorization acknowledgement before submission
- [x] Keep the operator registration token in React memory only; never persist or log it
- [x] Return HTTP 409 for duplicate origins without changing the successful 200 contract
- [x] Add HTTP-level route tests for success, duplicate, invalid token, missing acknowledgement, disabled registration, loopback, Host, Origin, prohibited target, and CORS preflight
- [x] Verify backend tests, Ruff, ESLint, and the frontend production build

## Phase 6 — Safe outbound request limits

- [x] Add a process-local per-origin request rate limiter with strict spacing and bounded state
- [x] Add a process-wide in-flight concurrency cap
- [x] Make `REQUESTS_PER_SECOND`, `MAX_CONCURRENT_REQUESTS`, and `MAX_TRACKED_ORIGINS` environment-driven with fail-closed validation
- [x] Enforce both controls inside `SafeHttpClient` after target validation and before socket creation
- [x] Require an explicitly injected limiter whenever custom client settings are used
- [x] Keep failed attempts paced (no slot refund) and release global slots on every path
- [x] Document that limits are process-local and require a shared implementation for multiple workers or instances
- [x] Add unit and loopback integration tests, then verify the full backend suite and Ruff

## Deferred

Scanner modules, scan execution, findings, reports, and any outbound HTTP scanning remain intentionally deferred. Target registration is local-only self-attestation and does not start a scan. Outbound request limits are implemented but are not exposed through an HTTP route yet.

## Phase 3 — Redirect control

- [x] Explicit redirect controller design and implementation
- [x] Redirect controller verification

## Phase 4 — Target registration

- [x] Local-only self-attestation and audit foundation
- [x] Phase 4 verification
