# WebVulnScanner

A BIA Cybersecurity Capstone project: a Python-based website vulnerability scanner built for **authorized targets only**.

## Current status

The project foundation is in place: a FastAPI backend, SQLite schema initialization, React/Vite dashboard shell, a frontend-to-backend health check, and local target registration. Phase 7 adds a bounded, same-origin HTTP reconnaissance engine in the service layer. It is not exposed through an HTTP route and is not wired to scan execution; findings, attack modules, and reports remain unimplemented.

## Run locally

After dependencies are installed:

```bash
source .venv/bin/activate
cd backend && uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

In a second terminal:

```bash
cd frontend && npm run dev
```

Open `http://127.0.0.1:5173`. The dashboard calls `GET http://127.0.0.1:8000/api/health`.

## Outbound request limits

Outbound requests are paced and capped per process:

| Variable | Default | Meaning |
|---|---|---|
| `REQUESTS_PER_SECOND` | `1.0` | Strict per-origin request spacing; must be finite and positive. |
| `MAX_CONCURRENT_REQUESTS` | `4` | Process-wide in-flight request cap (1–32). |
| `MAX_TRACKED_ORIGINS` | `1024` | Maximum origins tracked by the limiter; idle entries are pruned. |

These limits assume the single-process command above. Running multiple Uvicorn workers, containers, or application instances gives each process its own budget and therefore requires a shared limiter; distributed rate limiting is not supported.

## Reconnaissance limits

`ReconnaissanceEngine` performs passive, GET-only reconnaissance through the same target policy, redirect controller, safe HTTP client, and limiter. Each run has additional budgets:

| Variable | Default | Meaning |
|---|---|---|
| `RECON_MAX_PAGES` | `5` | Pages requested per run, including the initial target (1–50). |
| `RECON_MAX_LINKS_PER_PAGE` | `50` | Same-origin links retained from one page (0–500). |
| `RECON_MAX_TOTAL_LINKS` | `200` | Unique discovered links stored per run (0–5000). |
| `RECON_MAX_DEPTH` | `1` | Link-following depth below the initial target (0–5). |
| `RECON_TIME_BUDGET_SECONDS` | `20.0` | Cooperative wall-clock budget (positive, at most 300). |

The engine records status metadata, response headers with sensitive values redacted (cookies, authorization, tokens, secrets, API keys, sessions, and CSRF), HTML title, conservative server/`X-Powered-By`/generator fingerprints, and canonical same-origin anchors. It does not submit forms, execute JavaScript, parse non-HTML bodies, follow external links, or fetch subresources. Individual page failures become controlled issue codes rather than aborting the run. The initial target still raises a policy error when rejected. There is no reconnaissance HTTP route yet.

## Safety posture

Future scan features will require explicit authorization acknowledgement. The target-policy foundation rejects non-HTTP(S) URLs and embedded credentials; blocks non-public addresses by default; and reserves a disabled-by-default, explicitly allowlisted local-lab mode. The controlled HTTP client additionally applies process-local per-origin pacing and a global in-flight cap. Reconnaissance adds same-origin scope enforcement, hard page/link/depth budgets, a cooperative time budget, and output redaction on top of those controls. See [`docs/authorized-use.md`](docs/authorized-use.md), [`docs/architecture.md`](docs/architecture.md), and [`docs/threat-model.md`](docs/threat-model.md).
