"""Push-out formats that SMB tools can consume without any integration work."""

from __future__ import annotations

import csv
import io

from sluis.models import Indicator, IndicatorType


def edl(indicators: list[Indicator], kinds: set[IndicatorType], min_confidence: int = 60) -> str:
    """External Dynamic List: one value per line, as read by Palo Alto, Fortinet and others.

    URLs are written without the scheme, which is what firewall URL lists expect.
    """
    lines = []
    for ind in indicators:
        if ind.allowlisted or ind.confidence < min_confidence or ind.kind not in kinds:
            continue
        value = ind.value.split("://", 1)[-1] if ind.kind is IndicatorType.URL else ind.value
        lines.append(value)
    return "\n".join(sorted(set(lines))) + ("\n" if lines else "")


def to_csv(indicators: list[Indicator]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["type", "value", "confidence", "sources", "threats", "first_seen", "last_seen", "allowlisted"])
    for i in indicators:
        w.writerow(
            [
                i.kind.value,
                i.value,
                i.confidence,
                ";".join(i.sources),
                ";".join(i.threats),
                i.first_seen.isoformat(),
                i.last_seen.isoformat(),
                i.allowlisted,
            ]
        )
    return buf.getvalue()
