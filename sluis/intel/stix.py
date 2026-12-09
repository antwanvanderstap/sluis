"""Build STIX 2.1 objects from scored indicators.

Hand-written (no stix2 dependency) to keep the install small for SMBs. IDs are
deterministic UUIDv5 values, so re-running the pipeline updates objects instead of
creating duplicates in downstream platforms.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sluis.models import Indicator, IndicatorType, utcnow

NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")  # STIX 2.1 deterministic-ID namespace
IDENTITY_ID = f"identity--{uuid.uuid5(NAMESPACE, 'sluis')}"

_PATTERN_PATH = {
    IndicatorType.IPV4: "ipv4-addr:value",
    IndicatorType.IPV6: "ipv6-addr:value",
    IndicatorType.DOMAIN: "domain-name:value",
    IndicatorType.URL: "url:value",
    IndicatorType.SHA256: "file:hashes.'SHA-256'",
    IndicatorType.MD5: "file:hashes.MD5",
}


def _ts(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _sid(kind: str, *parts: str) -> str:
    return f"{kind}--{uuid.uuid5(NAMESPACE, '|'.join((kind, *parts)))}"


def pattern(ind: Indicator) -> str:
    escaped = ind.value.replace("\\", "\\\\").replace("'", "\\'")
    return f"[{_PATTERN_PATH[ind.kind]} = '{escaped}']"


def identity() -> dict:
    return {
        "type": "identity",
        "spec_version": "2.1",
        "id": IDENTITY_ID,
        "created": "2026-01-01T00:00:00.000Z",
        "modified": "2026-01-01T00:00:00.000Z",
        "name": "Sluis",
        "identity_class": "system",
    }


def to_objects(ind: Indicator, now: datetime | None = None) -> list[dict]:
    """One indicator -> STIX indicator (+ malware and 'indicates' relationship when known)."""
    now = now or utcnow()
    ind_id = _sid("indicator", ind.kind.value, ind.value)
    refs = [{"source_name": s.source, "url": s.reference} for s in ind.sightings if s.reference]
    labels = sorted({t for s in ind.sightings for t in s.tags})
    obj = {
        "type": "indicator",
        "spec_version": "2.1",
        "id": ind_id,
        "created": _ts(ind.first_seen),
        "modified": _ts(now),
        "created_by_ref": IDENTITY_ID,
        "name": f"{ind.kind.value}: {ind.value}",
        "description": f"Reported by: {', '.join(ind.sources)}",
        "indicator_types": ["malicious-activity"],
        "pattern": pattern(ind),
        "pattern_type": "stix",
        "valid_from": _ts(ind.first_seen),
        "confidence": ind.confidence,
    }
    if labels:
        obj["labels"] = labels
    if refs:
        obj["external_references"] = refs
    out = [obj]
    for family in ind.threats:
        mal_id = _sid("malware", family.lower())
        out.append(
            {
                "type": "malware",
                "spec_version": "2.1",
                "id": mal_id,
                "created": _ts(ind.first_seen),
                "modified": _ts(now),
                "created_by_ref": IDENTITY_ID,
                "name": family,
                "is_family": True,
            }
        )
        out.append(
            {
                "type": "relationship",
                "spec_version": "2.1",
                "id": _sid("relationship", ind_id, mal_id),
                "created": _ts(ind.first_seen),
                "modified": _ts(now),
                "created_by_ref": IDENTITY_ID,
                "relationship_type": "indicates",
                "source_ref": ind_id,
                "target_ref": mal_id,
            }
        )
    return out


def bundle(indicators: list[Indicator], min_confidence: int = 0, now: datetime | None = None) -> dict:
    objects: dict[str, dict] = {IDENTITY_ID: identity()}
    for ind in indicators:
        if ind.allowlisted or ind.confidence < min_confidence:
            continue
        for o in to_objects(ind, now=now):
            objects[o["id"]] = o  # malware objects shared across indicators are kept once
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": list(objects.values())}
