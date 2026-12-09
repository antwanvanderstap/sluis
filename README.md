# Sluis

**Open-source, one-command SOAR for small businesses.** Sluis pulls threat intelligence from free
feeds, matches it against the alerts and assets a small business already has, and runs plain-language
playbooks that **ask a person before changing anything**.

> *Sluis* (Dutch, "slœys") is a canal lock: it decides what flows through, and a lock keeper is
> always in control.

![status](https://img.shields.io/badge/status-early%20development-orange)
![license](https://img.shields.io/badge/license-MIT-blue)

## Why

Most SOAR platforms assume a SOC team, a SIEM budget and an automation engineer. A 40-person company
with one IT person has Microsoft 365, an EDR, Duo and a firewall, and nobody watching the gaps
between them. Sluis is built for that person:

- **One command to run.** `docker compose up`. Works offline with demo data, so you can see it work first.
- **Nothing happens without you.** Any step that changes something (log a user out, block an IP) waits for
  an Approve click. Runs are *practice mode* (dry run) by default.
- **Plain English.** Playbooks read top to bottom; every score comes with a reason.
- **Accessible.** The approvals page is keyboard-navigable, high-contrast and screen-reader friendly.
- **Free inputs.** Built on abuse.ch feeds, CISA KEV and free tiers of the tools SMBs already use.

## Quick start

```bash
git clone https://github.com/antwanvanderstap/sluis && cd sluis
docker compose up            # http://127.0.0.1:8080  (demo data, practice mode)
```

Or without Docker (Python 3.11+):

```bash
pip install -e ".[dev]"
sluis demo        # run the example playbooks against sample alerts
sluis intel       # scored indicators from the sample feeds
sluis exposure    # which machines have actively exploited vulnerabilities
sluis edl --type ipv4 url   # firewall blocklist
sluis serve       # API + TAXII server on :8080
```

Use real feeds with `SLUIS_MODE=live` (or `--live`). abuse.ch may require a free Auth-Key:
set `ABUSECH_AUTH_KEY`.

## What it does

```
 free feeds ──► normalize ─► de-dupe ─► score ─► allowlist ──┬─► STIX 2.1 / TAXII 2.1  (SIEMs, TIPs)
 (URLhaus,      (classify,    (merge      (trust,   (own nets,  ├─► firewall EDLs         (Palo Alto, Fortinet)
  ThreatFox,     canonical     across      corrob.,  domains)   ├─► CSV
  Feodo)         form)         feeds)      decay)               └─► playbook lookups
                                                                        │
 alerts (M365, EDR, Duo...) ──► match playbook ──► enrich ──► [ approve? ] ──► act ──► ticket / notify
                                                                        │
 CISA KEV × scanner findings × asset list ──► "patch these first" ──────┘
```

### Intel pipeline (`sluis/intel`)
- Parsers for **URLhaus**, **ThreatFox** and **Feodo Tracker**, tested against fixture files.
- Indicators are classified (IP, domain, URL, hash), normalized and merged across feeds.
- **Confidence scoring that explains itself:** feed trust + corroboration bonus − age decay
  (IPs decay twice as fast). Private ranges and your allowlist never score.
- **STIX 2.1** indicators, malware and `indicates` relationships with **deterministic IDs**, so
  re-runs update objects downstream instead of duplicating them.
- Read-only **TAXII 2.1** server (`/taxii2/`) and **External Dynamic Lists** (`/edl/ipv4.txt`).

### Exposure (`sluis/correlate.py`)
Joins **CISA Known Exploited Vulnerabilities** with scanner findings and an asset list, then ranks by
asset criticality, ransomware use and overdue status:

```
1. [priority 38] fs01 (Office file server) has CVE-2023-27997: Fortinet FortiOS ... SSL-VPN Heap-Based
   Buffer Overflow. Actively exploited; CISA fix-by date 2023-07-04. Used in ransomware campaigns.
```

### Playbooks (`sluis/playbooks`, `playbooks/examples`)
YAML playbooks with conditions, `${alert.x}` / `${steps.id.y}` references, **approval gates** and a
full audit log. See [docs/playbook-guide.md](docs/playbook-guide.md).

```yaml
  - id: revoke
    action: revoke_sessions
    when: {path: steps.intel.confidence, gte: 60}
    approval: required
    explain: Log ${alert.user} out of every device and app.
```

### Detections as code (`detections/`)
Sigma rules mapped to MITRE ATT&CK, each with true- and false-positive unit tests in CI.

## API

| Endpoint | Purpose |
|---|---|
| `POST /api/alerts` | Send an alert; matching playbooks start |
| `GET /api/runs`, `POST /api/runs/{id}/decision` | Review and approve or deny pending steps |
| `GET /` | Accessible approvals page |
| `GET /edl/{ipv4,url,domain}.txt` | Firewall blocklists |
| `GET /taxii2/` | TAXII 2.1 discovery (read-only collection of indicators ≥ 50 confidence) |
| `GET /api/indicators` | Scored indicators as JSON |

Write endpoints require `Authorization: Bearer $SLUIS_API_TOKEN` when that variable is set.
Bind to localhost or put Sluis behind your reverse proxy; see [docs/threat-model.md](docs/threat-model.md).

## Project layout

```
sluis/intel/        feeds, pipeline, scoring, STIX, exporters
sluis/playbooks/    engine and built-in actions
sluis/correlate.py  KEV exposure and indicator sightings
sluis/api.py        HTTP API, TAXII, EDLs, approvals page
playbooks/examples/ ready-to-read playbooks
detections/         Sigma rules + tests
demo/data/          synthetic sample data (documentation IPs and domains only)
docs/               architecture, playbook guide, threat model, roadmap
```

## Status and roadmap

Early development (v0.1): the intel pipeline, scoring, STIX/TAXII, EDLs, exposure ranking, playbook
engine and approvals flow work and are tested. Connectors to real tools and persistent storage are next.
See [docs/roadmap.md](docs/roadmap.md).

## About

Built by Antwan van der Stap: former SOC Tier 3 and OCI Threat Hunting manager at Oracle, GIAC GCTI
and GREM. Sluis packages patterns I've built in enterprise and MSSP SOCs into something a small
business can run itself.

All sample data uses RFC 5737 / RFC 2606 documentation addresses and invented organizations.

License: MIT
