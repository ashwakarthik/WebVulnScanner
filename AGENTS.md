# Contributor guidance

- Treat all scan targets as unauthorized unless the user has explicitly confirmed authorization.
- Never add brute-force, denial-of-service, destructive, or payload-execution behavior.
- Route all future HTTP requests through the target-policy and controlled HTTP-client layers.
- Validate the initial URL, DNS results, connection address, and every redirect destination.
- Keep local-lab mode disabled by default and require an exact explicit allowlist.
- Use JavaScript/JSX in `frontend`; do not introduce TypeScript without approval.
- Do not commit `.venv`, databases, `.env` files, `node_modules`, or generated build output.
