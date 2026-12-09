"""Correlate threat intel with what the business actually runs.

Two questions an SMB owner can act on:
  1. exposure():  which of my machines have a vulnerability that is being exploited
                  right now (CISA KEV), and which matter most?
  2. sightings(): has any machine of mine talked to a known-bad indicator?
"""

from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass
from datetime import date

from sluis.models import Indicator, classify, normalize_value

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CRITICALITY = {"high": 3, "medium": 2, "low": 1}


@dataclass
class Asset:
    hostname: str
    ip: str
    owner: str
    criticality: str  # high / medium / low


@dataclass
class Exposure:
    asset: Asset
    cve: str
    name: str
    ransomware: bool
    due_date: str
    priority: int  # higher = fix first

    def summary(self) -> str:
        rw = " Used in ransomware campaigns." if self.ransomware else ""
        return (
            f"{self.asset.hostname} ({self.asset.owner}) has {self.cve}: {self.name}. "
            f"Actively exploited; CISA fix-by date {self.due_date}.{rw}"
        )


def load_kev(text: str) -> dict[str, dict]:
    return {v["cveID"]: v for v in json.loads(text).get("vulnerabilities", [])}


def load_assets(text: str) -> dict[str, Asset]:
    rows = csv.DictReader(io.StringIO(text))
    return {r["hostname"]: Asset(r["hostname"], r["ip"], r["owner"], r["criticality"].lower()) for r in rows}


def exposure(scan_csv: str, assets: dict[str, Asset], kev: dict[str, dict]) -> list[Exposure]:
    """scan_csv: hostname,cve rows, as exported by most scanners (Nessus Essentials, OpenVAS...)."""
    out: list[Exposure] = []
    seen: set[tuple[str, str]] = set()
    for row in csv.DictReader(io.StringIO(scan_csv)):
        host, cve = row["hostname"].strip(), row["cve"].strip().upper()
        if (host, cve) in seen or cve not in kev or host not in assets:
            continue
        seen.add((host, cve))
        k, a = kev[cve], assets[host]
        ransomware = k.get("knownRansomwareCampaignUse", "").lower() == "known"
        overdue = k.get("dueDate", "9999-12-31") < date.today().isoformat()
        priority = CRITICALITY.get(a.criticality, 1) * 10 + (5 if ransomware else 0) + (3 if overdue else 0)
        out.append(Exposure(a, cve, k.get("vulnerabilityName", ""), ransomware, k.get("dueDate", ""), priority))
    return sorted(out, key=lambda e: (-e.priority, e.asset.hostname, e.cve))


@dataclass
class Match:
    event: dict
    field: str
    indicator: Indicator


def sightings(events: list[dict], indicators: list[Indicator], min_confidence: int = 50) -> list[Match]:
    """Match normalized events (any string field) against active indicators."""
    index = {i.key: i for i in indicators if not i.allowlisted and i.confidence >= min_confidence}
    matches = []
    for ev in events:
        for fld, value in ev.items():
            if not isinstance(value, str):
                continue
            kind = classify(value)
            if kind and (ind := index.get((kind.value, normalize_value(kind, value)))):
                matches.append(Match(ev, fld, ind))
    return matches
