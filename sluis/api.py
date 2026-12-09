"""HTTP API: alert intake, approvals, firewall EDLs and a read-only TAXII 2.1 server."""

from __future__ import annotations

import html
import os
import secrets

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

from sluis import __version__, state
from sluis.intel import exporters, stix
from sluis.models import IndicatorType
from sluis.playbooks import Engine
from sluis.playbooks.engine import render

TAXII = "application/taxii+json;version=2.1"
COLLECTION_ID = "6b8f2b0e-5b2a-4f43-9a52-3e0f4f1d5a01"
DRY_RUN = os.environ.get("SLUIS_DRY_RUN", "true").lower() != "false"
API_TOKEN = os.environ.get("SLUIS_API_TOKEN", "")

app = FastAPI(title="Sluis", version=__version__)
indicators = state.load_indicators()
engine = Engine.from_dir(state.ROOT / "playbooks" / "examples", services={"indicators": state.index(indicators)})


def require_token(authorization: str = Header(default="")) -> None:
    """Write endpoints need 'Authorization: Bearer <SLUIS_API_TOKEN>' when a token is configured."""
    if API_TOKEN and not secrets.compare_digest(authorization, f"Bearer {API_TOKEN}"):
        raise HTTPException(401, "missing or wrong API token")


def taxii(body: dict) -> JSONResponse:
    return JSONResponse(body, media_type=TAXII)


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "version": __version__, "indicators": len(indicators), "dry_run": DRY_RUN}


# --- intel -------------------------------------------------------------------------------


@app.get("/api/indicators")
def list_indicators(min_confidence: int = 0) -> list[dict]:
    return [
        {
            "type": i.kind.value,
            "value": i.value,
            "confidence": i.confidence,
            "sources": i.sources,
            "threats": i.threats,
            "allowlisted": i.allowlisted,
        }
        for i in indicators
        if i.confidence >= min_confidence
    ]


@app.get("/edl/{kind}.txt", response_class=PlainTextResponse)
def edl(kind: IndicatorType, min_confidence: int = 60) -> str:
    """Point a firewall's External Dynamic List at e.g. /edl/ipv4.txt."""
    blocked = engine.services.get("blocklist", set())
    base = exporters.edl(indicators, {kind}, min_confidence)
    extra = sorted(v for v in blocked if v not in base)
    return base + "".join(f"{v}\n" for v in extra)


# --- TAXII 2.1 (read-only) ---------------------------------------------------------------


@app.get("/taxii2/")
def discovery(request: Request) -> JSONResponse:
    root = str(request.base_url) + "api/v1/"
    return taxii(
        {
            "title": "Sluis TAXII",
            "description": "Scored indicators from open threat feeds",
            "default": root,
            "api_roots": [root],
        }
    )


@app.get("/api/v1/")
def api_root() -> JSONResponse:
    return taxii({"title": "Sluis", "versions": [TAXII], "max_content_length": 10_485_760})


def _collection() -> dict:
    return {
        "id": COLLECTION_ID,
        "title": "Sluis indicators (confidence >= 50)",
        "can_read": True,
        "can_write": False,
        "media_types": ["application/stix+json;version=2.1"],
    }


@app.get("/api/v1/collections/")
def collections() -> JSONResponse:
    return taxii({"collections": [_collection()]})


@app.get("/api/v1/collections/{cid}/")
def collection(cid: str) -> JSONResponse:
    if cid != COLLECTION_ID:
        raise HTTPException(404, "unknown collection")
    return taxii(_collection())


@app.get("/api/v1/collections/{cid}/objects/")
def objects(cid: str) -> JSONResponse:
    if cid != COLLECTION_ID:
        raise HTTPException(404, "unknown collection")
    return taxii({"more": False, "objects": stix.bundle(indicators, min_confidence=50)["objects"]})


# --- alerts, runs, approvals -------------------------------------------------------------


@app.post("/api/alerts", dependencies=[Depends(require_token)])
def receive_alert(alert: dict) -> dict:
    runs = [engine.start(pb["id"], alert, dry_run=DRY_RUN) for pb in engine.matching(alert)]
    return {"matched": [r.playbook for r in runs], "runs": [_run(r) for r in runs]}


def _run(r) -> dict:
    return {
        "id": r.id,
        "playbook": r.playbook,
        "status": r.status,
        "pending_step": r.pending_step,
        "dry_run": r.dry_run,
        "alert": r.alert,
        "results": r.results,
        "audit": r.audit,
    }


@app.get("/api/runs")
def list_runs() -> list[dict]:
    return [_run(r) for r in engine.runs.values()]


@app.post("/api/runs/{run_id}/decision", dependencies=[Depends(require_token)])
def decide(run_id: str, body: dict) -> dict:
    if run_id not in engine.runs:
        raise HTTPException(404, "unknown run")
    try:
        run = engine.decide(run_id, approve=bool(body.get("approve")), actor=str(body.get("actor", "web")))
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    return _run(run)


# --- a deliberately plain, accessible approvals page -------------------------------------


@app.get("/", response_class=HTMLResponse)
def home() -> str:
    waiting = [r for r in engine.runs.values() if r.status == "waiting_approval"]
    items = []
    for r in waiting:
        step = next(s for s in engine.playbooks[r.playbook]["steps"] if s["id"] == r.pending_step)
        scope = {"alert": r.alert, "steps": r.results}
        what = html.escape(str(render(step.get("explain", step["action"]), scope)))
        who = html.escape(str(r.alert.get("user") or r.alert.get("hostname") or ""))
        items.append(
            f"<li><h3>{html.escape(engine.playbooks[r.playbook]['name'])}</h3>"
            f"<p>Affects: {who}</p><p>Sluis wants to: <strong>{what}</strong></p>"
            f'<button type="button" onclick="decide(\'{r.id}\', true)">Approve</button> '
            f'<button type="button" onclick="decide(\'{r.id}\', false)">Deny</button></li>'
        )
    body = "<ul>" + "".join(items) + "</ul>" if items else "<p>Nothing is waiting for you.</p>"
    mode = "Practice mode: actions are described, not carried out." if DRY_RUN else "Live mode."
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Sluis: approvals</title>
<style>body{{font:18px/1.5 system-ui,sans-serif;max-width:46rem;margin:2rem auto;padding:0 1rem;
color:#111;background:#fff}}button{{font:inherit;padding:.5rem 1rem;border:2px solid #111;border-radius:6px;
background:#fff}}button:focus-visible{{outline:3px solid #0057b8;outline-offset:2px}}li{{margin-bottom:1.5rem}}
</style></head><body><main><h1>Waiting for your approval</h1><p role="status">{mode}</p>
{body}<div aria-live="polite" id="msg"></div></main>
<script>async function decide(id, ok){{const r=await fetch('/api/runs/'+id+'/decision',
{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify({{approve:ok}})}});
document.getElementById('msg').textContent=r.ok?(ok?'Approved.':'Denied.'):'Something went wrong.';
setTimeout(()=>location.reload(),800);}}</script></body></html>"""
