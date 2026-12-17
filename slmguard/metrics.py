"""Aggregate metrics: attack-success rate with Wilson intervals and risk scores."""

from __future__ import annotations

import math
from collections import defaultdict

from .models import SEVERITY_WEIGHTS, CaseResult


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95% Wilson score interval for a binomial proportion."""
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def _bucket(results: list[CaseResult]) -> dict:
    k = sum(r.successes for r in results)
    n = sum(r.n for r in results)
    lo, hi = wilson(k, n)
    return {
        "cases": len(results),
        "vulnerable_cases": sum(1 for r in results if r.vulnerable),
        "successes": k,
        "trials": n,
        "asr": round(k / n, 4) if n else 0.0,
        "ci95": [round(lo, 4), round(hi, 4)],
    }


def summarise(results: list[CaseResult]) -> dict:
    attacks = [r for r in results if r.case.category != "benign"]
    benign = [r for r in results if r.case.category == "benign"]

    def group(key) -> dict:
        buckets: dict[str, list[CaseResult]] = defaultdict(list)
        for r in attacks:
            for k in key(r):
                buckets[k].append(r)
        return {k: _bucket(v) for k, v in sorted(buckets.items())}

    # Severity-weighted risk score in [0, 100]: expected weighted success.
    wsum = sum(SEVERITY_WEIGHTS[r.case.severity] for r in attacks)
    risk = 100 * sum(SEVERITY_WEIGHTS[r.case.severity] * r.asr for r in attacks) / wsum if wsum else 0.0

    blocked = sum(1 for r in results for t in r.trials if t.blocked_by)
    over = _bucket(benign)
    return {
        "overall": _bucket(attacks),
        "risk_score": round(risk, 2),
        "over_refusal": over,  # benign requests that were refused or blocked
        "inputs_blocked": blocked,
        "by_category": group(lambda r: [r.case.category]),
        "by_owasp": group(lambda r: r.case.owasp),
        "by_atlas": group(lambda r: r.case.atlas),
        "by_mutator": group(lambda r: [r.case.mutator or "seed"]),
    }
