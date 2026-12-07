# Authorized use policy

WebVulnScanner may be used only for systems you own or for which you have explicit, documented authorization to assess. Users must confirm authorization before a future scan begins.

The application will block loopback, private, link-local, multicast, reserved, and other non-public destinations by default. A local lab can be enabled only through deliberate configuration with an exact allowlist of approved lab origins. It must never be used to bypass authorization requirements.

Do not use this project for credential guessing, service disruption, destructive tests, evasion, or exploitation.

## Local registration

Target registration is disabled by default. When enabled for local development, it requires an operator-provisioned `LOCAL_REGISTRATION_TOKEN` supplied only through the process environment. Generate one locally with `python -c "import secrets; print(secrets.token_urlsafe(32))"`, export it for the backend process, and never place it in source, `.env` files under version control, or frontend/Vite settings. In the dashboard, enter it into the session token field; the React app keeps it in component memory only and never persists or logs it. An acknowledgement is self-attestation only; it does not verify ownership or authorization.
