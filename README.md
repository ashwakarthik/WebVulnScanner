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

## Safety posture

Future scan features will require explicit authorization acknowledgement. The target-policy foundation rejects non-HTTP(S) URLs and embedded credentials; blocks non-public addresses by default; and reserves a disabled-by-default, explicitly allowlisted local-lab mode. See [`docs/authorized-use.md`](docs/authorized-use.md).
