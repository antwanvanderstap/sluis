"""Confidence scoring for indicators.

The score is deliberately simple and explainable, because the people reading it
in an SMB are IT generalists, not intel analysts:

  base        = trust weight of the strongest feed that reported it
  corroborate = +10 for each additional independent feed (max +20)
  decay       = linear loss of up to 50 points over DECAY_DAYS since last seen
                (IPs decay twice as fast: infrastructure gets recycled)
"""

from __future__ import annotations

from datetime import datetime

from sluis.models import Indicator, IndicatorType, utcnow

DEFAULT_WEIGHT = 50
DECAY_DAYS = 30


def score(ind: Indicator, weights: dict[str, int], now: datetime | None = None) -> int:
    now = now or utcnow()
    sources = ind.sources
    base = max((weights.get(s, DEFAULT_WEIGHT) for s in sources), default=0)
    corroborate = min(20, 10 * (len(sources) - 1))

    age_days = max(0.0, (now - ind.last_seen).total_seconds() / 86400)
    decay_days = DECAY_DAYS / 2 if ind.kind in (IndicatorType.IPV4, IndicatorType.IPV6) else DECAY_DAYS
    decay = min(50, round(50 * age_days / decay_days))

    return max(0, min(100, base + corroborate - decay))


def explain(ind: Indicator, weights: dict[str, int], now: datetime | None = None) -> str:
    """Plain-English reason for a score, shown in the UI next to the number."""
    srcs = ", ".join(ind.sources) or "no feeds"
    age = ((now or utcnow()) - ind.last_seen).days
    return f"Reported by {srcs}; last seen {age} day(s) ago; confidence {score(ind, weights, now)}/100."
