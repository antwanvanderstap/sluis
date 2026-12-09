# Architecture

## Goals

1. Runs on one small VM or a spare PC with `docker compose up`.
2. Safe by default: dry run, approval gates, allowlists, internal ranges never blocked.
3. Every number and every action can be explained in one sentence to a non-specialist.
4. Standard formats out (STIX 2.1, TAXII 2.1, EDL, CSV, OCSF planned) so it fits next to whatever
   the business adopts later.

## Components

| Component | Module | Notes |
|---|---|---|
| Feed collectors | `sluis/intel/feeds.py` | Parsing separated from fetching; every parser has fixture tests |
| Normalization + merge | `sluis/intel/pipeline.py` | Classify, canonicalize, merge sightings across feeds, allowlist |
| Scoring | `sluis/intel/scoring.py` | Feed trust + corroboration − age decay, with a plain-English explanation |
| STIX 2.1 | `sluis/intel/stix.py` | Indicator, malware, relationship; deterministic UUIDv5 IDs |
| Exporters | `sluis/intel/exporters.py` | EDL (firewalls), CSV |
| Correlation | `sluis/correlate.py` | KEV × scanner × assets; event-to-indicator sightings |
| Playbook engine | `sluis/playbooks/engine.py` | Conditions, references, approval pauses, audit log |
| Actions | `sluis/playbooks/actions.py` | Connector calls are injected; dry run by default |
| API | `sluis/api.py` | Alert intake, approvals, EDL and TAXII endpoints, approvals page |

## Data flow

1. **Collect.** Feeds are fetched on a schedule (live mode) or read from `demo/data` (demo mode).
2. **Normalize.** Each raw value is classified (IPv4/IPv6, domain, URL, SHA-256, MD5) and put in
   canonical form so the same indicator from two feeds becomes one record with two sightings.
3. **Score.** See `scoring.py`. Corroboration across independent feeds is the strongest signal;
   recycled infrastructure (IPs) loses trust fastest.
4. **Publish.** TAXII for platforms that speak it; EDLs for firewalls that don't need an integration.
5. **Respond.** Alerts arrive at `/api/alerts`, match playbook triggers, and run until they finish or
   reach a step that needs approval.

## Planned

- PostgreSQL storage for indicators, runs and audit log (v0.1 keeps state in memory).
- OCSF normalization for incoming alerts.
- Connectors: Microsoft Entra ID / Defender (Graph API), Duo Admin API, Slack / Teams approvals,
  Jira / generic webhook tickets, Splunk HEC / Elastic push.
- Optional local-LLM case summaries via Ollama, so SMB data never leaves the machine.
