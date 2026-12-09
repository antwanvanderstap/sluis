"""Built-in playbook actions.

Actions that change something outside Sluis go through a connector in
``ctx.services``. In dry-run mode (the default) they only describe what they
would do, so a new user can watch a playbook end to end before trusting it.
"""

from __future__ import annotations

from sluis.models import classify, normalize_value
from sluis.playbooks.engine import RunContext, action


@action("lookup_indicator")
def lookup_indicator(args: dict, ctx: RunContext) -> dict:
    value = str(args.get("value") or "")
    kind = classify(value)
    store = ctx.services.get("indicators", {})
    ind = store.get((kind.value, normalize_value(kind, value))) if kind else None
    if not ind or ind.allowlisted:
        return {"known_bad": False, "confidence": 0, "summary": f"{value or 'value'} not in threat intel"}
    return {
        "known_bad": True,
        "confidence": ind.confidence,
        "sources": ind.sources,
        "threats": ind.threats,
        "summary": f"{value} reported by {', '.join(ind.sources)} (confidence {ind.confidence})",
    }


@action("notify")
def notify(args: dict, ctx: RunContext) -> dict:
    msg = args.get("message", "")
    channel = args.get("channel", "default")
    sender = ctx.services.get("notifier")
    if sender and not ctx.dry_run:
        sender(channel, msg)
    return {"sent": not ctx.dry_run, "summary": f"[{channel}] {msg}"}


@action("create_ticket")
def create_ticket(args: dict, ctx: RunContext) -> dict:
    title = args.get("title", "Sluis case")
    tickets = ctx.services.get("tickets")
    if tickets and not ctx.dry_run:
        ref = tickets(title, args.get("body", ""))
        return {"ticket": ref, "summary": f"opened ticket {ref}"}
    return {"ticket": None, "summary": f"would open ticket: {title}"}


@action("revoke_sessions")
def revoke_sessions(args: dict, ctx: RunContext) -> dict:
    user = args.get("user", "")
    idp = ctx.services.get("identity")
    if idp and not ctx.dry_run:
        idp.revoke_sessions(user)
        return {"revoked": True, "summary": f"revoked sign-in sessions for {user}"}
    return {"revoked": False, "summary": f"would revoke sign-in sessions for {user}"}


@action("block_indicator")
def block_indicator(args: dict, ctx: RunContext) -> dict:
    """Add a value to the local blocklist that the firewall EDL endpoint serves."""
    value = str(args.get("value", ""))
    blocklist: set = ctx.services.setdefault("blocklist", set())
    if not ctx.dry_run:
        blocklist.add(value)
        return {"blocked": True, "summary": f"added {value} to the firewall blocklist"}
    return {"blocked": False, "summary": f"would add {value} to the firewall blocklist"}
