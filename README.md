<!--
  WebVulnScanner README
  Single canonical project landing page.
-->

<div align="center">

# WebVulnScanner

### Security, within scope.

**A security-focused web assessment project for authorized testing.**

React · Vite · Python · FastAPI

[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/API-FastAPI-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/Frontend-React-61DAFB?logo=react&logoColor=black)](https://react.dev/)
[![Vite](https://img.shields.io/badge/Build-Vite-646CFF?logo=vite&logoColor=white)](https://vite.dev/)
[![Last commit](https://img.shields.io/github/last-commit/ashwakarthik/WebVulnScanner?color=16a34a)](https://github.com/ashwakarthik/WebVulnScanner/commits/main)

[**Launch project website ↗**](https://ashwakarthik.github.io/WebVulnScanner/) ·
[Explore source](https://github.com/ashwakarthik/WebVulnScanner/tree/main) ·
[Architecture](docs/architecture.md) ·
[Authorized use](docs/authorized-use.md)

</div>

---

## Project overview

WebVulnScanner is a BIA Cybersecurity Capstone project exploring a controlled platform for web security assessment. The public source currently contains a React/Vite dashboard foundation, a Python/FastAPI backend, strict target validation, controlled outbound HTTP services, request governance, and a passive reconnaissance service.

<div align="center">
  <img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=600&size=16&duration=3000&pause=900&color=22D3EE&center=true&vCenter=true&width=680&lines=Validate+the+target.;Constrain+the+request.;Respect+the+scope.;Build+security+in+from+the+start." alt="Project principles">
</div>

> **Current status:** This is an actively developed project foundation, not a finished production scanner. The reconnaissance engine exists at the service layer; it is not yet exposed through an HTTP scan endpoint or connected to a complete scan-and-report workflow.

## Interface preview

View the [WebVulnScanner project website](https://ashwakarthik.github.io/WebVulnScanner/) for the animated landing page.

<!-- Add genuine screenshots from the running application to docs/screenshots/ before enabling this preview.
<div align="center">
  <img src="docs/screenshots/dashboard.png" width="92%" alt="WebVulnScanner dashboard">
  <p><sub>WebVulnScanner dashboard · actual application screenshot</sub></p>
</div>
-->

## Current capabilities

| Area | Implemented in the current public source |
|---|---|
| API foundation | FastAPI application and health endpoint |
| Dashboard foundation | React/Vite application shell and health integration |
| Target handling | Local target registration and strict target validation |
| Safe HTTP | IP-pinned outbound client, TLS verification, bounded responses |
| Redirect governance | Explicit destination validation, scope checks, loop detection and bounded hops |
| Request governance | Process-local per-origin pacing and global in-flight request cap |
| Reconnaissance | Passive GET-only, same-origin link discovery with page, link, depth and time budgets |
| Documentation | Architecture, threat model, authorized-use policy and progress notes |

### Not implemented yet

The current public source does **not** contain a complete scan execution workflow, a wired reconnaissance HTTP endpoint, a full findings lifecycle, attack modules, or report generation. The dashboard is a foundation, not a completed security product.

## Architecture

```text
                 ┌─────────────────────────────┐
                 │       React + Vite UI       │
                 │     Dashboard foundation    │
                 └──────────────┬──────────────┘
                                │ HTTP
                 ┌──────────────▼──────────────┐
                 │        FastAPI API         │
                 │      Health / targets      │
                 └──────────────┬──────────────┘
                                │
              ┌─────────────────▼─────────────────┐
              │             Core policy            │
              │       URL validation · DNS/IP      │
              └─────────────────┬─────────────────┘
                                │
      ┌─────────────────────────▼──────────────────────────┐
      │                 Controlled services                │
      │ Safe HTTP · Redirect controller · Rate limiter     │
      │ Bounded same-origin reconnaissance service          │
      └─────────────────────────────────────────────────────┘
```

## Security controls

- HTTP and HTTPS target validation; embedded URL credentials are rejected.
- Non-public, loopback, private, link-local, reserved, multicast and unspecified destinations are blocked in normal mode.
- DNS results are validated as a set, and outbound connections are pinned to an approved IP address.
- TLS certificate and hostname verification remain enabled.
- Redirect destinations are validated individually; HTTPS-to-HTTP downgrade redirects are rejected.
- The safe HTTP client permits GET and HEAD only.
- Per-origin request pacing, process-wide concurrency caps, timeouts and response-size limits constrain outbound activity.
- Reconnaissance remains passive, GET-only and same-origin, with page, link, depth and time budgets.
- Sensitive response-header values are redacted from reconnaissance output.

These controls do not replace explicit authorization, operator oversight or production security review. Rate limiting is process-local; multiple workers or application instances require a shared limiter design.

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

The API health endpoint is available at `http://127.0.0.1:8000/api/health`.

### 3. Start the frontend

In a second terminal, from the repository root:

```bash
cd frontend
npm ci
npm run dev
```

Open the local Vite URL printed by the development server (typically `http://127.0.0.1:5173`).

### Quality commands

Run from `frontend/`:

```bash
npm run build
npm run lint
```

Run from `backend/` after installing its requirements:

```bash
pytest
```

## Configuration

| Variable | Default | Purpose |
|---|---:|---|
| `REQUESTS_PER_SECOND` | `1.0` | Minimum spacing between requests to the same origin |
| `MAX_CONCURRENT_REQUESTS` | `4` | Process-wide in-flight outbound request cap |
| `MAX_TRACKED_ORIGINS` | `1024` | Bound on origins tracked by the limiter |
| `RECON_MAX_PAGES` | `5` | Maximum pages requested per reconnaissance run |
| `RECON_MAX_LINKS_PER_PAGE` | `50` | Same-origin links retained per page |
| `RECON_MAX_TOTAL_LINKS` | `200` | Maximum unique links retained per run |
| `RECON_MAX_DEPTH` | `1` | Maximum link-following depth |
| `RECON_TIME_BUDGET_SECONDS` | `20.0` | Cooperative time budget for one run |

Defaults and bounds are defined by the backend configuration. Do not commit credentials, private keys, production certificates, tokens or local environment files.

## Roadmap

- [x] FastAPI and React/Vite foundations
- [x] Target validation and local target registration
- [x] Controlled outbound HTTP and redirect handling
- [x] Per-origin request limiter
- [x] Bounded passive reconnaissance service
- [ ] Scan orchestration and HTTP API integration
- [ ] Findings lifecycle and evidence presentation
- [ ] Report generation and export
- [ ] End-to-end validation and deployment hardening

Roadmap status reflects the source currently in this repository and may change as development progresses.

## Documentation

- [Architecture](docs/architecture.md) — components and boundaries
- [Threat model](docs/threat-model.md) — risks and current mitigations
- [Authorized use](docs/authorized-use.md) — scope and responsible-use policy
- [Project progress](docs/PROGRESS.md) — implementation notes

## Responsible use

Use WebVulnScanner only on systems you own or systems for which you have explicit, documented permission to test. Follow the target owner's rules of engagement, rate limits and applicable laws.

Do not use this project for credential attacks, destructive testing, exploitation, evasion or denial-of-service activity. An authorization acknowledgement is self-attestation; it is not proof of permission.

## Contributing

Issues and pull requests are welcome. Include clear reproduction steps for bugs and tests for behavior changes. Do not publish live credentials, private keys, production certificates or sensitive third-party information in issues or commits.

## License

No license has been declared. Until a license is added, standard copyright applies and reuse should not be assumed to be permitted.

---

<div align="center">

**WebVulnScanner** · BIA Cybersecurity Capstone

<sub>Built with care. Scoped with intent. For authorized security work only.</sub>

</div>
