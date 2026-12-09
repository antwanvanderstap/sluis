"""Core data types shared by the intel pipeline, correlation and playbooks."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum


class IndicatorType(StrEnum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    SHA256 = "sha256"
    MD5 = "md5"


_SHA256 = re.compile(r"^[a-fA-F0-9]{64}$")
_MD5 = re.compile(r"^[a-fA-F0-9]{32}$")
_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,63}$")


def classify(value: str) -> IndicatorType | None:
    """Work out what kind of indicator a raw string is. Returns None if it is not one."""
    value = value.strip()
    if not value:
        return None
    if value.lower().startswith(("http://", "https://")):
        return IndicatorType.URL
    try:
        ip = ipaddress.ip_address(value)
        return IndicatorType.IPV4 if ip.version == 4 else IndicatorType.IPV6
    except ValueError:
        pass
    if _SHA256.match(value):
        return IndicatorType.SHA256
    if _MD5.match(value):
        return IndicatorType.MD5
    if _DOMAIN.match(value):
        return IndicatorType.DOMAIN
    return None


def normalize_value(kind: IndicatorType, value: str) -> str:
    """Canonical form used for de-duplication."""
    value = value.strip()
    if kind in (IndicatorType.DOMAIN, IndicatorType.SHA256, IndicatorType.MD5):
        return value.lower().rstrip(".")
    if kind in (IndicatorType.IPV4, IndicatorType.IPV6):
        return str(ipaddress.ip_address(value))
    return value


@dataclass
class Sighting:
    """One feed reporting one indicator."""

    source: str
    first_seen: datetime
    threat: str = ""  # malware family or threat label, e.g. "Emotet"
    tags: list[str] = field(default_factory=list)
    reference: str = ""


@dataclass
class Indicator:
    """An indicator after normalization and de-duplication across feeds."""

    kind: IndicatorType
    value: str
    sightings: list[Sighting] = field(default_factory=list)
    confidence: int = 0  # 0-100, set by scoring
    allowlisted: bool = False

    @property
    def key(self) -> tuple[str, str]:
        return (self.kind.value, self.value)

    @property
    def sources(self) -> list[str]:
        return sorted({s.source for s in self.sightings})

    @property
    def first_seen(self) -> datetime:
        return min(s.first_seen for s in self.sightings)

    @property
    def last_seen(self) -> datetime:
        return max(s.first_seen for s in self.sightings)

    @property
    def threats(self) -> list[str]:
        return sorted({s.threat for s in self.sightings if s.threat})


def utcnow() -> datetime:
    return datetime.now(UTC)
