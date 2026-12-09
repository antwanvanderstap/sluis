# Threat model (of Sluis itself)

A tool that can log users out and block traffic is a target. This is how Sluis limits the damage
if something goes wrong.

| Threat | Mitigation | Status |
|---|---|---|
| Poisoned feed tells Sluis to block something important (e.g. the company's own IP or Microsoft 365) | Internal ranges are hard-coded as never-block; allowlist for own domains and ranges; blocking needs human approval | Done |
| Low-quality single-source indicators cause false blocks | Confidence scoring with corroboration and decay; EDL default threshold 60 | Done |
| Attacker sends forged alerts to trigger actions | Bearer token on write endpoints; actions that change things require approval | Done (token) / planned: per-source HMAC signatures |
| Someone approves without authority | Approver name in audit log | Planned: real user accounts and roles for the approvals page |
| Connector credentials leak | Read only from environment / Docker secrets, never stored in the repo; least-privilege API scopes documented per connector | Planned with connectors |
| A playbook step crashes the service | Exceptions are caught per step; the run is marked failed and logged | Done |
| Template injection through alert fields | References only substitute values; no code is evaluated in playbooks | Done |
| Approvals page XSS through alert content | All alert-derived text is HTML-escaped | Done |

## Deployment guidance

- Bind to `127.0.0.1` (the default) or put Sluis behind a reverse proxy with TLS and SSO.
- Set `SLUIS_API_TOKEN` before exposing `/api/alerts` to other systems.
- Keep `SLUIS_DRY_RUN=true` until you have watched each playbook on real alerts.
- The approvals page has no login in v0.1; don't expose it beyond a trusted network.
