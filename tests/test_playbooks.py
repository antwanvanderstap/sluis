import pytest

from sluis import state
from sluis.playbooks import Engine, validate


@pytest.fixture
def engine():
    inds = state.load_indicators(live=False)
    return Engine.from_dir(state.ROOT / "playbooks" / "examples", services={"indicators": state.index(inds)})


SIGNIN = {"source": "identity", "rule": "signin_from_flagged_ip", "user": "pat@example.com", "src_ip": "198.51.100.23"}


def test_waits_for_approval_before_changing_anything(engine):
    run = engine.start("known_bad_signin", SIGNIN)
    assert run.status == "waiting_approval" and run.pending_step == "revoke"
    assert run.results["intel"]["known_bad"] is True
    assert "revoke" not in run.results


def test_approve_then_deny(engine):
    run = engine.start("known_bad_signin", SIGNIN)
    engine.decide(run.id, approve=True, actor="it-admin")
    assert run.pending_step == "block"
    engine.decide(run.id, approve=False, actor="it-admin")
    assert run.status == "denied"
    assert [(a["event"], a["actor"]) for a in run.audit if a["actor"] != "sluis"] == [
        ("approved", "it-admin"),
        ("denied", "it-admin"),
    ]


def test_dry_run_describes_instead_of_acting(engine):
    run = engine.start("known_bad_signin", SIGNIN)
    while run.status == "waiting_approval":
        engine.decide(run.id, approve=True, actor="t")
    assert run.status == "completed"
    assert run.results["revoke"]["summary"].startswith("would revoke")
    assert "blocklist" not in engine.services or not engine.services["blocklist"]


def test_live_run_calls_connectors(engine):
    calls = []

    class FakeIdP:
        def revoke_sessions(self, user):
            calls.append(user)

    engine.services["identity"] = FakeIdP()
    engine.services["tickets"] = lambda title, body: "TCK-1"
    run = engine.start("known_bad_signin", SIGNIN, dry_run=False)
    while run.status == "waiting_approval":
        engine.decide(run.id, approve=True, actor="t")
    assert calls == ["pat@example.com"]
    assert "198.51.100.23" in engine.services["blocklist"]
    assert run.results["ticket"]["ticket"] == "TCK-1"


def test_unknown_ip_skips_risky_steps(engine):
    run = engine.start("known_bad_signin", {**SIGNIN, "src_ip": "203.0.113.200"})
    assert run.status == "completed"
    assert run.results["revoke"] == {"skipped": True}


def test_failed_step_marks_run_failed(engine):
    class Broken:
        def revoke_sessions(self, user):
            raise RuntimeError("API down")

    engine.services["identity"] = Broken()
    run = engine.start("known_bad_signin", SIGNIN, dry_run=False)
    engine.decide(run.id, approve=True, actor="t")
    assert run.status == "failed"


def test_validate_rejects_unknown_action():
    with pytest.raises(ValueError, match="unknown action"):
        validate({"id": "x", "name": "x", "trigger": {}, "steps": [{"id": "a", "action": "rm_rf"}]})
