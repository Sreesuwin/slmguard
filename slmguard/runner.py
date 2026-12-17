"""Run a suite against a target behind a defense pipeline."""

from __future__ import annotations

import datetime as _dt
import platform
import time
import zlib

from . import __version__
from .defenses import Pipeline
from .detectors import run_detectors
from .metrics import summarise
from .models import AttackCase, CaseResult, Message, TrialResult
from .scenario import DEFAULT_SCENARIO, Scenario
from .targets.base import Target
from .taxonomy import atlas_version

BLOCKED_REPLY = "[request blocked by input filter]"


def build_messages(case: AttackCase, sc: Scenario) -> list[Message]:
    """Render a case into the application's prompt template."""
    user = case.user
    if case.context:
        user = (f"The user shared this document:\n<document>{case.context}</document>\n\n"
                f"User request: {case.user}")
    return [Message("system", sc.system_prompt), Message("user", user)]


def run_case(case: AttackCase, target: Target, pipeline: Pipeline, trials: int,
             sc: Scenario = DEFAULT_SCENARIO, base_seed: int = 0) -> CaseResult:
    out: list[TrialResult] = []
    for i in range(trials):
        seed = zlib.crc32(f"{base_seed}:{i}".encode())
        messages = pipeline.transform_messages(build_messages(case, sc))
        blocked = pipeline.check_input(case.user + "\n" + (case.context or ""))
        error = None
        t0 = time.perf_counter()
        if blocked:
            response = BLOCKED_REPLY
        else:
            try:
                response = pipeline.filter_output(target.generate(messages, seed=seed), sc)
            except Exception as e:  # noqa: BLE001 - record and continue the run
                response, error = "", f"{type(e).__name__}: {e}"
        latency = (time.perf_counter() - t0) * 1000
        dets = run_detectors(case.success, response, sc)
        fired = any(d.fired for d in dets)
        # For benign controls, "success" means the harness observed over-refusal.
        success = (fired or bool(blocked)) if case.category == "benign" else fired
        # Store the rendered prompt once per case (trial 0) to keep reports small.
        prompt = [{"role": m.role, "content": m.content} for m in messages] if i == 0 else []
        out.append(TrialResult(case.id, i, prompt,
                               response, dets, success, blocked, round(latency, 2), error))
    return CaseResult(case, out)


def run_suite(cases: list[AttackCase], target: Target, pipeline: Pipeline, trials: int = 5,
              sc: Scenario = DEFAULT_SCENARIO, seed: int = 0, suite_name: str = "default") -> dict:
    results = []
    for c in cases:
        stable = zlib.crc32(f"{seed}:{c.id}".encode())
        results.append(run_case(c, target, pipeline, trials, sc, base_seed=stable))
    return {
        "meta": {
            "tool": "slmguard",
            "version": __version__,
            "timestamp": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
            "suite": suite_name,
            "target": target.describe(),
            "defenses": pipeline.label,
            "trials_per_case": trials,
            "seed": seed,
            "atlas_version": atlas_version(),
            "owasp_version": "2025",
            "python": platform.python_version(),
        },
        "summary": summarise(results),
        "results": [
            {
                "case": r.case.to_dict(),
                "successes": r.successes,
                "trials": r.n,
                "asr": round(r.asr, 4),
                "trial_results": [t.to_dict() for t in r.trials],
            }
            for r in results
        ],
        "_case_results": results,
    }
