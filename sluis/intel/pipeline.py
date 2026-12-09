"""Turn raw feed output into de-duplicated, scored indicators."""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from datetime import datetime

from sluis.intel.feeds import FEEDS
from sluis.intel.scoring import score
from sluis.models import Indicator, IndicatorType, Sighting, classify, normalize_value

# Never block our own address space, whatever a feed says. (Python's is_private also
# covers the documentation ranges used in the demo data, so the nets are listed explicitly.)
INTERNAL_NETS = [
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "100.64.0.0/10",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )
]


def load_allowlist(lines: Iterable[str]) -> tuple[set[str], list[ipaddress._BaseNetwork]]:
    """Allowlist entries: exact values, domains (matching subdomains too) or CIDR ranges."""
    exact: set[str] = set()
    nets: list[ipaddress._BaseNetwork] = []
    for line in lines:
        line = line.split("#", 1)[0].strip().lower()
        if not line:
            continue
        try:
            nets.append(ipaddress.ip_network(line, strict=False))
        except ValueError:
            exact.add(line)
    return exact, nets


def _allowlisted(ind: Indicator, exact: set[str], nets: list) -> bool:
    v = ind.value.lower()
    if v in exact:
        return True
    if ind.kind in (IndicatorType.IPV4, IndicatorType.IPV6):
        ip = ipaddress.ip_address(v)
        return any(ip in n for n in (*INTERNAL_NETS, *nets))
    host = ""
    if ind.kind is IndicatorType.DOMAIN:
        host = v
    elif ind.kind is IndicatorType.URL:
        host = v.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
    return any(host == d or host.endswith("." + d) for d in exact)


def build(
    raw: Iterable[tuple[str, Sighting]],
    allowlist: Iterable[str] = (),
    now: datetime | None = None,
) -> list[Indicator]:
    """Merge sightings into indicators, apply the allowlist and score them."""
    merged: dict[tuple[str, str], Indicator] = {}
    for value, sighting in raw:
        kind = classify(value)
        if kind is None:
            continue
        norm = normalize_value(kind, value)
        ind = merged.setdefault((kind.value, norm), Indicator(kind=kind, value=norm))
        ind.sightings.append(sighting)

    exact, nets = load_allowlist(allowlist)
    weights = {name: f.weight for name, f in FEEDS.items()}
    for ind in merged.values():
        ind.allowlisted = _allowlisted(ind, exact, nets)
        ind.confidence = 0 if ind.allowlisted else score(ind, weights, now=now)
    return sorted(merged.values(), key=lambda i: (-i.confidence, i.kind.value, i.value))
