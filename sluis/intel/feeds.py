"""Feed definitions and parsers.

Each parser takes the raw text of a feed download and yields (raw_value, Sighting)
pairs. Parsing is kept separate from fetching so every parser can be unit-tested
against fixture files, and so the demo can run fully offline.
"""

from __future__ import annotations

import csv
import io
import json
import os
import urllib.request
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime

from sluis.models import Sighting

USER_AGENT = "sluis/0.1 (+https://github.com/antwanvanderstap/sluis)"


def _ts(value: str) -> datetime:
    """Parse the timestamp styles the free feeds use; fall back to now."""
    value = (value or "").strip().replace("T", " ").replace("Z", "")
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S UTC", "%Y-%m-%d"):
        try:
            return datetime.strptime(value.replace(" UTC", ""), fmt.replace(" UTC", "")).replace(tzinfo=UTC)
        except ValueError:
            continue
    return datetime.now(UTC)


def parse_urlhaus_csv(text: str) -> Iterator[tuple[str, Sighting]]:
    """abuse.ch URLhaus 'csv_recent' export. Comment lines start with '#'."""
    lines = [ln for ln in text.splitlines() if ln and not ln.startswith("#")]
    reader = csv.reader(io.StringIO("\n".join(lines)))
    for row in reader:
        if len(row) < 8:
            continue
        _id, date_added, url, status, _last_online, threat, tags, link = row[:8]
        if status != "online":
            continue
        yield (
            url,
            Sighting(
                source="urlhaus",
                first_seen=_ts(date_added),
                threat=threat,
                tags=[t for t in tags.split(",") if t],
                reference=link,
            ),
        )


def parse_threatfox_json(text: str) -> Iterator[tuple[str, Sighting]]:
    """abuse.ch ThreatFox 'json/recent' export: {id: [ {ioc_value, ...} ]}."""
    data = json.loads(text)
    for entries in data.values():
        for e in entries:
            value = e.get("ioc_value", "")
            if e.get("ioc_type") == "ip:port":
                value = value.rsplit(":", 1)[0]
            tags = e.get("tags") or ""
            yield (
                value,
                Sighting(
                    source="threatfox",
                    first_seen=_ts(e.get("first_seen_utc", "")),
                    threat=e.get("malware_printable", ""),
                    tags=[t for t in (tags.split(",") if isinstance(tags, str) else tags) if t],
                    reference=e.get("reference") or "",
                ),
            )


def parse_feodo_json(text: str) -> Iterator[tuple[str, Sighting]]:
    """abuse.ch Feodo Tracker botnet C2 IP blocklist (JSON)."""
    for e in json.loads(text):
        yield (
            e["ip_address"],
            Sighting(
                source="feodotracker",
                first_seen=_ts(e.get("first_seen", "")),
                threat=e.get("malware", ""),
                tags=["botnet-c2"],
            ),
        )


def parse_plaintext(source: str) -> Callable[[str], Iterator[tuple[str, Sighting]]]:
    """Generic one-indicator-per-line list (comments with '#')."""

    def _parse(text: str) -> Iterator[tuple[str, Sighting]]:
        now = datetime.now(UTC)
        for line in text.splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                yield line, Sighting(source=source, first_seen=now)

    return _parse


@dataclass(frozen=True)
class Feed:
    name: str
    url: str
    parser: Callable[[str], Iterator[tuple[str, Sighting]]]
    weight: int  # how much one sighting from this feed is trusted (0-100)
    auth_env: str = ""  # env var holding an optional API/auth key


FEEDS: dict[str, Feed] = {
    "urlhaus": Feed(
        "urlhaus", "https://urlhaus.abuse.ch/downloads/csv_recent/", parse_urlhaus_csv, 70, "ABUSECH_AUTH_KEY"
    ),
    "threatfox": Feed(
        "threatfox", "https://threatfox.abuse.ch/export/json/recent/", parse_threatfox_json, 65, "ABUSECH_AUTH_KEY"
    ),
    "feodotracker": Feed(
        "feodotracker",
        "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
        parse_feodo_json,
        85,
        "ABUSECH_AUTH_KEY",
    ),
}


def fetch(feed: Feed, timeout: int = 30) -> str:
    headers = {"User-Agent": USER_AGENT}
    if feed.auth_env and os.environ.get(feed.auth_env):
        headers["Auth-Key"] = os.environ[feed.auth_env]
    req = urllib.request.Request(feed.url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - fixed https URLs
        return resp.read().decode("utf-8", errors="replace")
