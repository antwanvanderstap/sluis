# Roadmap

## v0.1: foundation (current)
- [x] Feed parsers: URLhaus, ThreatFox, Feodo Tracker
- [x] Normalization, cross-feed merge, allowlist, explainable confidence scoring
- [x] STIX 2.1 bundle with deterministic IDs; read-only TAXII 2.1 server
- [x] Firewall EDL export
- [x] CISA KEV × scanner × asset exposure ranking
- [x] Playbook engine with conditions, approval gates, dry run and audit log
- [x] Accessible approvals page
- [x] Sigma rules with unit tests; CI (pytest, ruff, gitleaks)

## v0.2: persistence and scheduling
- [ ] PostgreSQL storage for indicators, runs, audit log
- [ ] Scheduled feed refresh with per-feed health status
- [ ] Live CISA KEV download; Nessus Essentials / OpenVAS CSV import
- [ ] Login and roles for the approvals page

## v0.3: connectors
- [ ] Microsoft Entra ID sign-in logs + session revoke (Graph API, least-privilege app registration)
- [ ] Microsoft Defender for Endpoint alerts + custom indicators
- [ ] Duo Admin API (authentication logs, user lockout)
- [ ] Slack and Microsoft Teams: approve/deny from the message
- [ ] Jira and generic webhook tickets
- [ ] Push to Splunk HEC and Elastic

## v0.4: smarter triage
- [ ] OCSF normalization for incoming alerts
- [ ] Optional case summaries with a local LLM (Ollama) or an opt-in hosted model
- [ ] More enrichment: AbuseIPDB, GreyNoise community, VirusTotal (free tiers, cached, rate-limited)
- [ ] Sigma rules generated from high-confidence intel, converted with pySigma
