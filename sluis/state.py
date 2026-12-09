"""Load intel either live from the feeds or from the bundled demo data.

v0.1 keeps state in memory; PostgreSQL storage is on the roadmap (docs/roadmap.md).
"""

from __future__ import annotations

import json
import os
from datetime import datetime
from pathlib import Path

from sluis.intel import feeds, pipeline
from sluis.models import Indicator

# Where playbooks/ and demo/ live: the repo checkout, or SLUIS_HOME (set in the Docker image).
ROOT = Path(os.environ.get("SLUIS_HOME") or Path(__file__).resolve().parent.parent)
DEMO = ROOT / "demo" / "data"
DEMO_NOW = datetime.fromisoformat("2026-12-06T12:00:00+00:00")  # fixed clock so the demo is reproducible

_DEMO_FILES = {
    "urlhaus": ("urlhaus_sample.csv", feeds.parse_urlhaus_csv),
    "threatfox": ("threatfox_sample.json", feeds.parse_threatfox_json),
    "feodotracker": ("feodo_sample.json", feeds.parse_feodo_json),
}


def demo_mode() -> bool:
    return os.environ.get("SLUIS_MODE", "demo").lower() == "demo"


def load_indicators(live: bool | None = None, allowlist_path: Path | None = None) -> list[Indicator]:
    live = (not demo_mode()) if live is None else live
    raw = []
    if live:
        for feed in feeds.FEEDS.values():
            raw.extend(feed.parser(feeds.fetch(feed)))
    else:
        for name, parser in _DEMO_FILES.values():
            raw.extend(parser((DEMO / name).read_text()))
    allow_file = allowlist_path or Path(os.environ.get("SLUIS_ALLOWLIST", DEMO / "allowlist.txt"))
    allow = allow_file.read_text().splitlines() if allow_file.exists() else []
    return pipeline.build(raw, allow, now=None if live else DEMO_NOW)


def index(indicators: list[Indicator]) -> dict[tuple[str, str], Indicator]:
    return {i.key: i for i in indicators}


def demo_alerts() -> list[dict]:
    return json.loads((DEMO / "alerts.json").read_text())
