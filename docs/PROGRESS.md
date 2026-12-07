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

## Deferred

Scanner modules, scan execution, findings, reports, rate limiting, and any outbound HTTP scanning remain intentionally deferred. Target registration is local-only self-attestation and does not start a scan.

## Phase 3 — Redirect control

- [x] Explicit redirect controller design and implementation
- [x] Redirect controller verification

## Phase 4 — Target registration

- [x] Local-only self-attestation and audit foundation
- [x] Phase 4 verification
