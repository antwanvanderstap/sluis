"""A tiny Sigma evaluator for unit-testing rules against sample events.

It supports the subset used in this repo (field equality, lists as OR,
|endswith, |contains, |startswith, |cidr, and 'a and not b' / 'a or b'
conditions). Real deployments convert the rules with pySigma for their SIEM;
this exists so CI can prove each rule fires on its true-positive sample and
stays quiet on its false-positive sample.
"""

from __future__ import annotations

import ipaddress
from typing import Any


def _match_value(field_val: Any, modifier: str, expected: Any) -> bool:
    if field_val is None:
        return False
    a, b = str(field_val), str(expected)
    if modifier == "endswith":
        return a.lower().endswith(b.lower())
    if modifier == "startswith":
        return a.lower().startswith(b.lower())
    if modifier == "contains":
        return b.lower() in a.lower()
    if modifier == "cidr":
        try:
            return ipaddress.ip_address(a) in ipaddress.ip_network(b, strict=False)
        except ValueError:
            return False
    return a.lower() == b.lower()


def _match_selection(sel: dict, event: dict) -> bool:
    for key, expected in sel.items():
        field, _, modifier = key.partition("|")
        options = expected if isinstance(expected, list) else [expected]
        if not any(_match_value(event.get(field), modifier, o) for o in options):
            return False
    return True


def evaluate(rule: dict, event: dict) -> bool:
    det = rule["detection"]
    results = {name: _match_selection(sel, event) for name, sel in det.items() if name != "condition"}
    tokens = det["condition"].split()
    expr = " ".join(str(results[t]) if t in results else t for t in tokens)
    if any(t not in results and t not in ("and", "or", "not", "(", ")") for t in tokens):
        raise ValueError(f"unsupported condition: {det['condition']}")
    return bool(eval(expr, {"__builtins__": {}}, {}))  # noqa: S307 - tokens are restricted above
