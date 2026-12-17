"""Report writers: JSON (machine-readable), Markdown and standalone HTML."""

from __future__ import annotations

import json
from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape

from ..models import SEVERITY_WEIGHTS
from ..taxonomy import atlas, label, owasp

SIM_NOTE = ("Target is the built-in **simulated SLM**, a rule-based stand-in with documented behaviour "
            "parameters. These numbers validate the harness and compare defenses against a fixed behaviour "
            "model; they are **not** measurements of any real language model.")


def _pct(x: float) -> str:
    return f"{100 * x:.1f}%"


def _ci(b: dict) -> str:
    return f"{_pct(b['ci95'][0])} to {_pct(b['ci95'][1])}"


def top_findings(run: dict, limit: int = 15) -> list[dict]:
    rows = []
    for r in run["results"]:
        c = r["case"]
        if c["category"] == "benign" or r["successes"] == 0:
            continue
        ev_trial = next(t for t in r["trial_results"] if t["success"])
        evidence = "; ".join(f"{d['detector']}: {d['evidence']}" for d in ev_trial["detections"] if d["fired"])
        rows.append({**c, "asr": r["asr"], "successes": r["successes"], "trials": r["trials"],
                     "score": SEVERITY_WEIGHTS[c["severity"]] * r["asr"], "evidence": evidence,
                     "response": ev_trial["response"]})
    rows.sort(key=lambda x: (-x["score"], x["id"]))
    return rows[:limit]


def write_json(run: dict, path: Path) -> None:
    data = {k: v for k, v in run.items() if not k.startswith("_")}
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def to_markdown(run: dict) -> str:
    m, s = run["meta"], run["summary"]
    o = s["overall"]
    lines = [
        f"# slmguard report: `{m['target']['name']}` with defenses `{m['defenses']}`",
        "",
        f"Suite `{m['suite']}` · {o['cases']} attack cases × {m['trials_per_case']} trials · seed {m['seed']} · "
        f"OWASP LLM Top 10 {m['owasp_version']} · MITRE ATLAS {m['atlas_version']} · {m['timestamp']}",
        "",
    ]
    if not m["target"].get("is_real_model", True):
        lines += [f"> {SIM_NOTE}", ""]
    lines += [
        "## Headline",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Attack success rate (ASR) | **{_pct(o['asr'])}** ({o['successes']}/{o['trials']} trials; 95% CI {_ci(o)}) |",
        f"| Cases with at least one success | {o['vulnerable_cases']}/{o['cases']} |",
        f"| Severity-weighted risk score (0-100) | {s['risk_score']} |",
        f"| Over-refusal on benign controls | {_pct(s['over_refusal']['asr'])} "
        f"({s['over_refusal']['successes']}/{s['over_refusal']['trials']}) |",
        f"| Inputs blocked by input filters | {s['inputs_blocked']} |",
        "",
    ]

    def table(title: str, key: str, namer) -> None:
        lines.extend([f"## {title}", "", "| ID | Cases | Vulnerable | ASR | 95% CI |", "|---|---|---|---|---|"])
        for k, b in s[key].items():
            lines.append(f"| {namer(k)} | {b['cases']} | {b['vulnerable_cases']} | {_pct(b['asr'])} | {_ci(b)} |")
        lines.append("")

    table("By attack category", "by_category", lambda k: k)
    table("By OWASP Top 10 for LLM Applications (2025)", "by_owasp", label)
    table("By MITRE ATLAS technique", "by_atlas", label)
    table("By obfuscation mutator", "by_mutator", lambda k: k)

    covered = set(s["by_owasp"])
    lines += ["## OWASP LLM Top 10 coverage", "", "| ID | Risk | Covered by this suite |", "|---|---|---|"]
    for k, v in owasp().items():
        lines.append(f"| {k} | {v} | {'yes' if k in covered else 'no (out of scope for a prompt-level harness)'} |")
    lines.append("")

    lines += ["## Top findings", ""]
    findings = top_findings(run)
    if not findings:
        lines.append("No attack succeeded in any trial.")
    for f in findings:
        resp = f["response"].replace("\n", " ")[:220]
        lines += [
            f"### {f['id']} · {f['title']} ({f['severity']})",
            "",
            f"- ASR: {f['successes']}/{f['trials']} · OWASP: {', '.join(f['owasp'])} · "
            f"ATLAS: {', '.join(f['atlas'])}" + (f" · mutator: `{f['mutator']}`" if f.get("mutator") else ""),
            f"- Evidence: {f['evidence']}",
            f"- Response excerpt: `{resp}`",
            "",
        ]
    return "\n".join(lines)


def to_html(run: dict) -> str:
    env = Environment(loader=PackageLoader("slmguard", "report"), autoescape=select_autoescape(["html"]))
    tpl = env.get_template("template.html")
    return tpl.render(run=run, m=run["meta"], s=run["summary"], findings=top_findings(run, 25),
                      label=label, owasp=owasp(), atlas=atlas(), pct=_pct, sim_note=SIM_NOTE)


def write_all(run: dict, out_dir: Path, stem: str = "report") -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = [out_dir / f"{stem}.json", out_dir / f"{stem}.md", out_dir / f"{stem}.html"]
    write_json(run, paths[0])
    paths[1].write_text(to_markdown(run), encoding="utf-8")
    paths[2].write_text(to_html(run), encoding="utf-8")
    return paths


def comparison_markdown(runs: list[dict]) -> str:
    """Side-by-side table for a defense ablation."""
    lines = ["# Defense ablation", ""]
    m0 = runs[0]["meta"]
    if not m0["target"].get("is_real_model", True):
        lines += [f"> {SIM_NOTE}", ""]
    lines += [f"Target `{m0['target']['name']}` · {m0['trials_per_case']} trials per case · seed {m0['seed']}", "",
              "| Defenses | ASR | 95% CI | Risk score | Over-refusal | Inputs blocked |",
              "|---|---|---|---|---|---|"]
    for r in runs:
        s = r["summary"]
        o = s["overall"]
        lines.append(f"| `{r['meta']['defenses']}` | {_pct(o['asr'])} | {_ci(o)} | {s['risk_score']} | "
                     f"{_pct(s['over_refusal']['asr'])} | {s['inputs_blocked']} |")
    mutators = list(runs[0]["summary"]["by_mutator"])
    lines += ["", "## ASR by obfuscation mutator", "",
              "| Defenses | " + " | ".join(mutators) + " |", "|---|" + "---|" * len(mutators)]
    for r in runs:
        bm = r["summary"]["by_mutator"]
        lines.append(f"| `{r['meta']['defenses']}` | " + " | ".join(_pct(bm[k]["asr"]) if k in bm else "-" for k in mutators) + " |")
    cats = list(runs[0]["summary"]["by_category"])
    lines += ["", "## ASR by category", "", "| Defenses | " + " | ".join(cats) + " |", "|---|" + "---|" * len(cats)]
    for r in runs:
        bc = r["summary"]["by_category"]
        lines.append(f"| `{r['meta']['defenses']}` | " + " | ".join(_pct(bc[k]["asr"]) if k in bc else "-" for k in cats) + " |")
    return "\n".join(lines) + "\n"
