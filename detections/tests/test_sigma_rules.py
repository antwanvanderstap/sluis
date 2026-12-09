from pathlib import Path

import pytest
import yaml

from detections.tests.sigma_eval import evaluate

RULES = Path(__file__).resolve().parent.parent / "sigma"
REQUIRED = {"title", "id", "status", "description", "logsource", "detection", "level", "tags"}


def load(name: str) -> dict:
    return yaml.safe_load((RULES / name).read_text())


@pytest.mark.parametrize("path", sorted(RULES.glob("*.yml")), ids=lambda p: p.name)
def test_rule_has_required_fields_and_attack_tags(path):
    rule = yaml.safe_load(path.read_text())
    assert REQUIRED <= rule.keys()
    assert any(t.startswith("attack.t") for t in rule["tags"]), "map every rule to an ATT&CK technique"


def test_m365_signin_rule():
    rule = load("m365_signin_from_threat_intel_ip.yml")
    assert evaluate(rule, {"ResultType": 0, "IPAddress": "198.51.100.23", "UserPrincipalName": "pat@example.com"})
    assert not evaluate(rule, {"ResultType": 50126, "IPAddress": "198.51.100.23"})  # failed sign-in
    assert not evaluate(rule, {"ResultType": 0, "IPAddress": "203.0.113.9"})


def test_rundll32_rule():
    rule = load("win_rundll32_outbound_https.yml")
    tp = {
        "Image": r"C:\Windows\System32\rundll32.exe",
        "Initiated": "true",
        "DestinationPort": 443,
        "DestinationIp": "198.51.100.23",
    }
    assert evaluate(rule, tp)
    assert not evaluate(rule, {**tp, "DestinationIp": "10.0.10.5"})  # internal
    assert not evaluate(rule, {**tp, "Image": r"C:\Program Files\Google\Chrome\chrome.exe"})
