"""A small, readable playbook engine.

Playbooks are YAML files an IT generalist can read top to bottom:

    name: Suspicious sign-in from a known-bad IP
    trigger: {source: identity, rule: impossible_travel}
    steps:
      - id: intel
        action: lookup_indicator
        with: {value: "${alert.src_ip}"}
      - id: revoke
        action: revoke_sessions
        when: {path: steps.intel.confidence, gte: 60}
        approval: required          # a human clicks Approve before this runs
        with: {user: "${alert.user}"}

Design choices:
  * Any step that changes something outside Sluis can require approval; the run
    pauses (status "waiting_approval") until someone approves or denies it.
  * Runs are dry-run by default: actions report what they *would* do.
  * Every step writes to the run's audit log.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from sluis.models import utcnow

Action = Callable[[dict, "RunContext"], dict]
ACTIONS: dict[str, Action] = {}
_VAR = re.compile(r"\$\{([a-zA-Z0-9_.]+)\}")


def action(name: str) -> Callable[[Action], Action]:
    def register(fn: Action) -> Action:
        ACTIONS[name] = fn
        return fn

    return register


@dataclass
class RunContext:
    alert: dict
    dry_run: bool = True
    services: dict[str, Any] = field(default_factory=dict)  # injected connectors / stores


@dataclass
class Run:
    playbook: str
    alert: dict
    dry_run: bool = True
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    status: str = "running"  # running | waiting_approval | completed | denied | failed
    position: int = 0
    results: dict[str, dict] = field(default_factory=dict)
    audit: list[dict] = field(default_factory=list)
    pending_step: str | None = None

    def log(self, step: str, event: str, detail: str = "", actor: str = "sluis") -> None:
        self.audit.append({"at": utcnow().isoformat(), "step": step, "event": event, "detail": detail, "actor": actor})


def _lookup(path: str, scope: dict) -> Any:
    cur: Any = scope
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def render(value: Any, scope: dict) -> Any:
    """Replace ${alert.x} / ${steps.id.y} references. A lone reference keeps its type."""
    if isinstance(value, str):
        m = _VAR.fullmatch(value)
        if m:
            return _lookup(m.group(1), scope)
        return _VAR.sub(lambda mm: str(_lookup(mm.group(1), scope) or ""), value)
    if isinstance(value, dict):
        return {k: render(v, scope) for k, v in value.items()}
    if isinstance(value, list):
        return [render(v, scope) for v in value]
    return value


def condition(when: dict | None, scope: dict) -> bool:
    if not when:
        return True
    val = _lookup(when["path"], scope)
    checks = {
        "eq": lambda a, b: a == b,
        "ne": lambda a, b: a != b,
        "gte": lambda a, b: a is not None and a >= b,
        "lte": lambda a, b: a is not None and a <= b,
        "in": lambda a, b: a in b,
        "truthy": lambda a, b: bool(a) == b,
    }
    return all(fn(val, when[op]) for op, fn in checks.items() if op in when)


class Engine:
    def __init__(self, playbooks: dict[str, dict], services: dict[str, Any] | None = None):
        self.playbooks = playbooks
        self.services = services or {}
        self.runs: dict[str, Run] = {}

    @classmethod
    def from_dir(cls, path: str | Path, services: dict[str, Any] | None = None) -> Engine:
        books = {}
        for f in sorted(Path(path).glob("*.yml")):
            pb = yaml.safe_load(f.read_text())
            validate(pb, f.name)
            books[pb["id"]] = pb
        return cls(books, services)

    def matching(self, alert: dict) -> list[dict]:
        out = []
        for pb in self.playbooks.values():
            trig = pb.get("trigger", {})
            if all(alert.get(k) == v for k, v in trig.items()):
                out.append(pb)
        return out

    def start(self, playbook_id: str, alert: dict, dry_run: bool = True) -> Run:
        run = Run(playbook=playbook_id, alert=alert, dry_run=dry_run)
        self.runs[run.id] = run
        run.log("-", "started", f"playbook {playbook_id}, dry_run={dry_run}")
        return self._advance(run)

    def decide(self, run_id: str, approve: bool, actor: str) -> Run:
        run = self.runs[run_id]
        if run.status != "waiting_approval":
            raise ValueError(f"run {run_id} is not waiting for approval")
        step_id = run.pending_step or "-"
        run.pending_step = None
        if not approve:
            run.status = "denied"
            run.log(step_id, "denied", actor=actor)
            return run
        run.log(step_id, "approved", actor=actor)
        run.status = "running"
        return self._advance(run, approved=step_id)

    def _advance(self, run: Run, approved: str | None = None) -> Run:
        steps = self.playbooks[run.playbook]["steps"]
        ctx = RunContext(alert=run.alert, dry_run=run.dry_run, services=self.services)
        while run.position < len(steps):
            step = steps[run.position]
            sid = step["id"]
            scope = {"alert": run.alert, "steps": run.results}
            if not condition(step.get("when"), scope):
                run.results[sid] = {"skipped": True}
                run.log(sid, "skipped", "condition not met")
                run.position += 1
                continue
            if step.get("approval") == "required" and approved != sid:
                run.status, run.pending_step = "waiting_approval", sid
                run.log(sid, "waiting_approval", render(step.get("explain", step["action"]), scope))
                return run
            try:
                result = ACTIONS[step["action"]](render(step.get("with", {}), scope), ctx)
            except Exception as exc:  # noqa: BLE001 - a failed step must never crash the service
                run.status = "failed"
                run.log(sid, "failed", repr(exc))
                return run
            run.results[sid] = result
            run.log(sid, "done", result.get("summary", ""))
            run.position += 1
            approved = None
        run.status = "completed"
        run.log("-", "completed")
        return run


def validate(pb: dict, name: str = "playbook") -> None:
    for key in ("id", "name", "trigger", "steps"):
        if key not in pb:
            raise ValueError(f"{name}: missing '{key}'")
    ids = [s.get("id") for s in pb["steps"]]
    if len(ids) != len(set(ids)) or None in ids:
        raise ValueError(f"{name}: every step needs a unique id")
    for s in pb["steps"]:
        if s.get("action") not in ACTIONS:
            raise ValueError(f"{name}: unknown action '{s.get('action')}' in step '{s['id']}'")
