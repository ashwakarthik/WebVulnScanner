# WebVulnScanner

A BIA Cybersecurity Capstone project: a Python-based website vulnerability scanner built for **authorized targets only**.

## Current status

The project foundation is in place: a FastAPI backend, SQLite schema initialization, React/Vite dashboard shell, a frontend-to-backend health check, and local target registration. Vulnerability scanning is deliberately not implemented yet.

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

## Safety posture

Future scan features will require explicit authorization acknowledgement. The target-policy foundation rejects non-HTTP(S) URLs and embedded credentials; blocks non-public addresses by default; and reserves a disabled-by-default, explicitly allowlisted local-lab mode. The controlled HTTP client additionally applies process-local per-origin pacing and a global in-flight cap. See [`docs/authorized-use.md`](docs/authorized-use.md) and [`docs/architecture.md`](docs/architecture.md).
