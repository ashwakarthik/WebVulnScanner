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
| Resource exhaustion | Implemented process-local per-origin request pacing (`REQUESTS_PER_SECOND`), a global in-flight cap (`MAX_CONCURRENT_REQUESTS`), bounded limiter state (`MAX_TRACKED_ORIGINS`), connection/read timeouts, and response-size limits. Reconnaissance adds page, per-page link, total link, depth, and time budgets; limiter waits are attempted at most once per hop and never beyond the remaining budget. The limiter is authoritative for the single-process deployment only; multiple workers or instances require a shared limiter. |
| Recon scope expansion or unintended crawling | Follow only canonical links whose origin exactly matches the initial target; parse anchors only; never follow external links, forms, scripts, meta refreshes, or subresources. Page attempts, depth, and stored links are hard-bounded; elapsed time is cooperatively bounded. Cross-origin redirects permitted by the exact server allowlist are not analyzed as recon scope. |
| Link-based SSRF or unaudited requests | Filter discovered links with syntax-only canonicalization, but treat that result as untrusted: every selected URL is revalidated by `TargetPolicy` and connected through the IP-pinned `SafeHttpClient` immediately before the request. |
| Sensitive values in reconnaissance output | Redact response header values whose names indicate cookies, authorization, tokens, secrets, API keys, sessions, or CSRF. Do not store request headers, operator cookies, request bodies, or response bodies. Page issues contain only URL, bounded code, and depth. |
| Malicious or malformed HTML | Parse with the non-executing standard-library `HTMLParser`; skip non-HTML content types; tolerate malformed markup; cap raw anchors, title, generator text, response body size, and total stored links. |
| Unauthorized assessment | Explicit acknowledgement is required before future scans and must be audited with the scan record. No reconnaissance or scanning HTTP route exists yet; the Phase 7 engine is service-layer only. |
| Local environment access | Local-lab mode defaults off and accepts only an exact configured origin allowlist. |

## Non-goals

No brute-force, credential attacks, payload exploitation, destructive testing, or denial-of-service behavior will be implemented.
