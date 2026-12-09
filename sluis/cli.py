"""Command-line entry point.

    sluis intel                 # show scored indicators
    sluis intel --stix out.json # write a STIX 2.1 bundle
    sluis edl --type ipv4       # print a firewall blocklist
    sluis exposure              # KEV x asset inventory: what to patch first
    sluis demo                  # run the example playbooks against demo alerts
    sluis serve                 # start the API / TAXII server

Demo data is used unless SLUIS_MODE=live (or --live) is set.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from sluis import correlate, state
from sluis.intel import exporters, stix
from sluis.models import IndicatorType
from sluis.playbooks import Engine


def cmd_intel(args: argparse.Namespace) -> None:
    inds = state.load_indicators(live=args.live or None)
    if args.stix:
        Path(args.stix).write_text(json.dumps(stix.bundle(inds, args.min_confidence), indent=2))
        print(f"wrote STIX 2.1 bundle to {args.stix}")
        return
    if args.csv:
        sys.stdout.write(exporters.to_csv(inds))
        return
    print(f"{'conf':>4}  {'type':<7} {'value':<52} sources")
    for i in inds:
        flag = "  (allowlisted)" if i.allowlisted else ""
        print(f"{i.confidence:>4}  {i.kind.value:<7} {i.value[:52]:<52} {', '.join(i.sources)}{flag}")


def cmd_edl(args: argparse.Namespace) -> None:
    inds = state.load_indicators(live=args.live or None)
    kinds = {IndicatorType(t) for t in args.type}
    sys.stdout.write(exporters.edl(inds, kinds, args.min_confidence))


def cmd_exposure(args: argparse.Namespace) -> None:
    d = state.DEMO
    kev = correlate.load_kev(Path(args.kev).read_text() if args.kev else (d / "kev_sample.json").read_text())
    assets = correlate.load_assets(Path(args.assets or d / "assets.csv").read_text())
    findings = Path(args.scan or d / "scan_findings.csv").read_text()
    exposures = correlate.exposure(findings, assets, kev)
    if not exposures:
        print("No known-exploited vulnerabilities found on your assets.")
    for n, e in enumerate(exposures, 1):
        print(f"{n}. [priority {e.priority}] {e.summary()}")


def cmd_demo(args: argparse.Namespace) -> None:
    inds = state.load_indicators(live=False)
    engine = Engine.from_dir(state.ROOT / "playbooks" / "examples", services={"indicators": state.index(inds)})
    for alert in state.demo_alerts():
        for pb in engine.matching(alert):
            run = engine.start(pb["id"], alert, dry_run=True)
            while run.status == "waiting_approval":  # the demo approves everything
                engine.decide(run.id, approve=True, actor="demo-approver")
            print(f"\n== {pb['name']}  [{run.status}]  alert: {alert.get('user') or alert.get('hostname')}")
            for entry in run.audit:
                print(f"   {entry['step']:<8} {entry['event']:<17} {entry['detail']}")


def cmd_serve(args: argparse.Namespace) -> None:
    import uvicorn

    uvicorn.run("sluis.api:app", host=args.host, port=args.port)


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="sluis", description="Accessible SOAR for small businesses")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("intel", help="show scored indicators")
    s.add_argument("--live", action="store_true", help="download the real feeds")
    s.add_argument("--stix", help="write a STIX 2.1 bundle to this file")
    s.add_argument("--csv", action="store_true")
    s.add_argument("--min-confidence", type=int, default=0)
    s.set_defaults(fn=cmd_intel)

    s = sub.add_parser("edl", help="print a firewall External Dynamic List")
    s.add_argument("--live", action="store_true")
    s.add_argument("--type", nargs="+", default=["ipv4"], choices=[t.value for t in IndicatorType])
    s.add_argument("--min-confidence", type=int, default=60)
    s.set_defaults(fn=cmd_edl)

    s = sub.add_parser("exposure", help="which assets have actively exploited vulnerabilities")
    s.add_argument("--kev"), s.add_argument("--assets"), s.add_argument("--scan")
    s.set_defaults(fn=cmd_exposure)

    s = sub.add_parser("demo", help="run example playbooks against demo alerts")
    s.set_defaults(fn=cmd_demo)

    s = sub.add_parser("serve", help="start the API and TAXII server")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8080)
    s.set_defaults(fn=cmd_serve)

    args = p.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
