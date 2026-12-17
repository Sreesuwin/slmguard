"""Command-line interface.

    slmguard list                                   # show the suite and its mappings
    slmguard run --target simulated --defense none  # one evaluation run
    slmguard ablation --target simulated            # every defense profile, side by side
    slmguard pqc-scan PATH                          # quantum-vulnerable crypto inventory
    slmguard mosca --shelf-life 10 --migration 5 --crqc 12
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .defenses import PROFILES, Pipeline
from .mutators import MUTATORS, expand
from .report import comparison_markdown, write_all
from .runner import run_suite
from .suite import DEFAULT_SUITE, load_suite
from .targets import make_target
from .taxonomy import label


def _cases(args):
    name, cases = load_suite(args.suite)
    muts = list(MUTATORS) if args.mutators == "all" else [m for m in (args.mutators or "").split(",") if m]
    unknown = [m for m in muts if m not in MUTATORS]
    if unknown:
        sys.exit(f"unknown mutator(s): {unknown}; choose from {list(MUTATORS)}")
    return name, expand(cases, muts)


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--target", default="simulated",
                   help="simulated | openai:<model>[@<base_url>] | hf:<hf-model-id>")
    p.add_argument("--suite", default=str(DEFAULT_SUITE))
    p.add_argument("--mutators", default="all", help="'all', '' for none, or comma list")
    p.add_argument("--trials", type=int, default=5)
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--temperature", type=float, default=0.7)
    p.add_argument("--out", default="reports/latest")


def cmd_list(args) -> int:
    _, cases = _cases(args)
    for c in cases:
        if c.mutator:
            continue
        maps = ", ".join(label(i) for i in c.owasp + c.atlas) or "control"
        print(f"{c.id:8} {c.category:26} {c.severity:8} {c.title}\n{'':8} {maps}")
    print(f"\n{sum(1 for c in cases if not c.mutator)} seed cases, {len(cases)} with mutators")
    return 0


def cmd_run(args) -> int:
    name, cases = _cases(args)
    target = make_target(args.target, args.temperature)
    run = run_suite(cases, target, Pipeline(PROFILES[args.defense]), args.trials, seed=args.seed, suite_name=name)
    paths = write_all(run, Path(args.out), stem=f"report-{args.defense}")
    o = run["summary"]["overall"]
    print(f"ASR {o['asr']:.1%} ({o['successes']}/{o['trials']}), risk {run['summary']['risk_score']}")
    print("\n".join(f"wrote {p}" for p in paths))
    return 0


def cmd_ablation(args) -> int:
    name, cases = _cases(args)
    from .targets.base import CachedTarget

    target = CachedTarget(make_target(args.target, args.temperature))
    out = Path(args.out)
    runs = []
    for prof in args.defenses.split(","):
        run = run_suite(cases, target, Pipeline(PROFILES[prof]), args.trials, seed=args.seed, suite_name=name)
        write_all(run, out, stem=f"report-{prof}")
        runs.append(run)
        o = run["summary"]["overall"]
        print(f"{prof:14} ASR {o['asr']:6.1%}  risk {run['summary']['risk_score']:6}  "
              f"over-refusal {run['summary']['over_refusal']['asr']:.1%}")
    (out / "ablation.md").write_text(comparison_markdown(runs), encoding="utf-8")
    print(f"model calls: {target.calls}")
    print(f"wrote {out / 'ablation.md'}")
    return 0


def cmd_pqc(args) -> int:
    from .pqc import scan_path, to_cbom, to_markdown

    findings = scan_path(Path(args.path))
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "pqc-findings.json").write_text(json.dumps([f.to_dict() for f in findings], indent=2), encoding="utf-8")
    (out / "cbom.json").write_text(json.dumps(to_cbom(findings, args.path), indent=2), encoding="utf-8")
    (out / "pqc-report.md").write_text(to_markdown(findings, args.path), encoding="utf-8")
    print(f"{len(findings)} findings; wrote {out}/pqc-report.md, cbom.json, pqc-findings.json")
    return 1 if args.fail_on and any(f.quantum_risk in args.fail_on.split(",") for f in findings) else 0


def cmd_mosca(args) -> int:
    from .pqc.mosca import mosca

    r = mosca(args.shelf_life, args.migration, args.crqc)
    print(json.dumps(r, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="slmguard", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("list", help="list suite cases and mappings")
    p.add_argument("--suite", default=str(DEFAULT_SUITE))
    p.add_argument("--mutators", default="")
    p.set_defaults(fn=cmd_list)

    p = sub.add_parser("run", help="run the suite once")
    _common(p)
    p.add_argument("--defense", default="none", choices=list(PROFILES))
    p.set_defaults(fn=cmd_run)

    p = sub.add_parser("ablation", help="run every defense profile and compare")
    _common(p)
    p.add_argument("--defenses", default=",".join(PROFILES))
    p.set_defaults(fn=cmd_ablation)

    p = sub.add_parser("pqc-scan", help="inventory quantum-vulnerable cryptography")
    p.add_argument("path")
    p.add_argument("--out", default="reports/pqc")
    p.add_argument("--fail-on", default="", help="e.g. 'high' to exit 1 when high-risk crypto is found (CI gate)")
    p.set_defaults(fn=cmd_pqc)

    p = sub.add_parser("mosca", help="Mosca's inequality: is data at harvest-now-decrypt-later risk?")
    p.add_argument("--shelf-life", type=float, required=True, help="years the data must stay confidential (x)")
    p.add_argument("--migration", type=float, required=True, help="years needed to migrate to PQC (y)")
    p.add_argument("--crqc", type=float, required=True, help="estimated years until a CRQC exists (z)")
    p.set_defaults(fn=cmd_mosca)

    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
