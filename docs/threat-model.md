# Threat model

## Assets

User authorization acknowledgement, scan history, findings, service availability, and networks reachable from the backend.

## Primary threats and controls

| Threat | Control |
|---|---|
| SSRF to internal services | Allow only HTTP(S); resolve DNS; block non-public IPs; revalidate redirects and connection destination. |
| DNS rebinding | Resolve and validate immediately before each outbound request; do not trust an earlier DNS result. |
| Redirect bypass | Disable automatic unrestricted redirects; validate every next URL; enforce a low redirect cap. |
| Redirect scope escape | Keep the initial origin as scope; require an exact server-side allowlist for cross-origin redirects; reject HTTPS-to-HTTP downgrade redirects. |
| Resource exhaustion | Conservative per-target rate limits, connection/read timeouts, concurrency caps, and response-size limits. |
| Unauthorized assessment | Explicit acknowledgement before future scans; audit it with the scan record; no scanning endpoint on Day 1. |
| Local environment access | Local-lab mode defaults off and accepts only an exact configured origin allowlist. |

## Non-goals

No brute-force, credential attacks, payload exploitation, destructive testing, or denial-of-service behavior will be implemented.
