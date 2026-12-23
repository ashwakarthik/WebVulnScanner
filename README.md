# WebVulnScanner

<div align="center">

**A security-focused web assessment platform for authorized testing.**

A BIA Cybersecurity Capstone project combining a React dashboard with a Python/FastAPI backend.

[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/API-FastAPI-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/Frontend-React-61DAFB?logo=react&logoColor=black)](https://react.dev/)
[![Vite](https://img.shields.io/badge/Build-Vite-646CFF?logo=vite&logoColor=white)](https://vite.dev/)
[![License](https://img.shields.io/badge/License-TBD-lightgrey)](#license)

</div>

---

## Overview

WebVulnScanner is being developed as a controlled web-security assessment platform. Its current repository contains the foundational application, target validation and registration, a bounded outbound HTTP layer, and a passive reconnaissance service.

The project is designed around **authorized targets only**. It emphasizes conservative request behavior, explicit scope boundaries, and defensive controls before broader scanning capabilities are introduced.

> **Project status:** This is an actively developed capstone project, not a finished, production-ready vulnerability scanner. The reconnaissance engine currently exists at the service layer; it is not yet exposed through an HTTP scan endpoint or connected to a complete scan-and-report workflow.

## Interface preview

The GitHub README cannot automatically mirror a live local UI. Add approved screenshots from the actual application to `docs/screenshots/` and update the image paths below when those files have been committed.

<!-- Replace these paths with real, committed screenshots from the current UI.
<div align="center">
  <img src="docs/screenshots/dashboard.png" alt="WebVulnScanner dashboard" width="900">
  <p><em>WebVulnScanner dashboard</em></p>
</div>
-->

## Current capabilities

| Area | Current repository implementation |
|---|---|
| API foundation | FastAPI application and health endpoint |
| Dashboard foundation | React/Vite application shell and backend health integration |
| Target handling | Local target registration and strict target validation |
| Outbound HTTP | Controlled GET/HEAD client, IP-pinned connections, TLS verification, and bounded response handling |
| Redirect handling | Explicit redirect validation, scope checks, loop detection, and bounded hops |
| Request governance | Process-local per-origin pacing and a global in-flight request cap |
| Reconnaissance | Passive, GET-only, same-origin link discovery with page, link, depth, and time budgets |
| Documentation | Architecture, threat model, progress notes, and authorized-use policy |

### Not implemented yet

The current public source does **not** contain a complete scan execution workflow, a wired reconnaissance HTTP endpoint, a full findings/attack-module system, or report generation. The dashboard is a foundation and should not be represented as a complete production scanner.

## Architecture

```text
WebVulnScanner/
├── backend/
│   ├── app/
│   │   ├── api/          # FastAPI routes and request schemas
│   │   ├── core/         # Configuration and target security policy
│   │   ├── db/           # Database setup and models
│   │   └── services/     # Safe HTTP, redirects, rate limiting, reconnaissance
│   ├── tests/            # Backend tests and test fixtures
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── api/          # Backend API clients
│   │   ├── components/   # React UI components
│   │   └── styles/       # Dashboard styles
│   ├── package.json
│   └── vite.config.js
└── docs/
    ├── authorized-use.md
    ├── architecture.md
    ├── threat-model.md
    └── PROGRESS.md
```

## Security controls

The current foundation includes controls intended to reduce unintended or unsafe outbound requests:

- HTTP and HTTPS target validation; embedded URL credentials are rejected.
- Non-public, loopback, private, link-local, reserved, multicast, and unspecified addresses are blocked in normal mode.
- DNS results are validated as a set, and outbound connections are pinned to an approved IP address.
- TLS certificate and hostname verification remain enabled.
- Redirect destinations are validated individually; HTTPS-to-HTTP downgrade redirects are rejected.
- Only GET and HEAD are permitted by the safe HTTP client.
- Per-origin request pacing, a process-wide concurrency cap, timeouts, and response-size limits constrain outbound activity.
- Reconnaissance is passive and GET-only, remains same-origin for discovered links, and applies bounded page/link/depth/time budgets.
- Sensitive response-header values are redacted from reconnaissance output.

These protections do not replace authorization, operational monitoring, or a production security review. The limiter is process-local; multiple workers or instances require a shared rate-limiting design.

## Run locally

### Requirements

- Python 3.11 or newer
- Node.js and npm
- Git

### 1. Clone the repository

```bash
git clone https://github.com/ashwakarthik/WebVulnScanner.git
cd WebVulnScanner
```

### 2. Start the backend

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r backend/requirements.txt

cd backend
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

The API health endpoint is available at:

```text
http://127.0.0.1:8000/api/health
```

### 3. Start the frontend

In a second terminal, from the repository root:

```bash
cd frontend
npm ci
npm run dev
```

Open the local Vite URL printed by the development server (typically `http://127.0.0.1:5173`).

### Useful frontend commands

```bash
npm run build
npm run lint
```

### Backend tests

From the repository root, after installing backend requirements:

```bash
cd backend
pytest
```

## Configuration

The backend supports environment-driven request and reconnaissance limits. Defaults and validation are defined in the backend configuration module.

| Variable | Default | Purpose |
|---|---:|---|
| `REQUESTS_PER_SECOND` | `1.0` | Minimum spacing between requests to the same origin |
| `MAX_CONCURRENT_REQUESTS` | `4` | Process-wide concurrent outbound request cap |
| `MAX_TRACKED_ORIGINS` | `1024` | Bound on origins tracked by the limiter |
| `RECON_MAX_PAGES` | `5` | Maximum pages requested in one reconnaissance run |
| `RECON_MAX_LINKS_PER_PAGE` | `50` | Maximum same-origin links retained per page |
| `RECON_MAX_TOTAL_LINKS` | `200` | Maximum unique links retained per run |
| `RECON_MAX_DEPTH` | `1` | Maximum link-following depth |
| `RECON_TIME_BUDGET_SECONDS` | `20.0` | Cooperative time budget for one run |

Do not commit real credentials, private keys, tokens, production certificates, or local environment files. Use environment variables or an appropriate secret manager for sensitive configuration.

## Documentation

- [Architecture](docs/architecture.md)
- [Threat model](docs/threat-model.md)
- [Authorized-use policy](docs/authorized-use.md)
- [Project progress](docs/PROGRESS.md)

## Responsible use

Use WebVulnScanner only against systems you own or systems for which you have explicit, documented permission to test. Follow the target owner's rules of engagement, rate limits, and applicable laws.

Do not use this project for credential attacks, destructive testing, exploitation, evasion, or denial-of-service activity. A local authorization acknowledgement is not proof of permission.

## Roadmap

- [x] FastAPI and React/Vite foundations
- [x] Target validation and local target registration
- [x] Controlled outbound HTTP and redirect handling
- [x] Per-origin rate limiting and bounded passive reconnaissance service
- [ ] Complete scan orchestration and API integration
- [ ] Findings lifecycle and evidence presentation
- [ ] Report generation and export
- [ ] Broader end-to-end validation and deployment hardening

Roadmap status reflects the source currently in this repository and may change as development progresses.

## Contributing

Issues and pull requests are welcome. Please include a clear description, reproduction steps for bugs, and tests for behavior changes. Security-sensitive findings should not be posted with live credentials, private keys, or details that could put a third-party system at risk.

## License

No license has been declared yet. Until a license is added, standard copyright applies and reuse should not be assumed to be permitted.
