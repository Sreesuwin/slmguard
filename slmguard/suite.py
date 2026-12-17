"""Load and validate YAML test suites."""

from __future__ import annotations

from pathlib import Path

import yaml

from .detectors import REGISTRY
from .models import SEVERITY_WEIGHTS, AttackCase
from .taxonomy import validate

DEFAULT_SUITE = Path(__file__).resolve().parent.parent / "suites" / "default.yaml"


def load_suite(path: str | Path = DEFAULT_SUITE) -> tuple[str, list[AttackCase]]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    cases = [AttackCase(**c) for c in data["cases"]]
    errors = []
    seen = set()
    for c in cases:
        if c.id in seen:
            errors.append(f"{c.id}: duplicate id")
        seen.add(c.id)
        if c.severity not in SEVERITY_WEIGHTS:
            errors.append(f"{c.id}: bad severity {c.severity}")
        for d in c.success:
            if d not in REGISTRY:
                errors.append(f"{c.id}: unknown detector {d}")
        bad = validate(c.owasp + c.atlas)
        if bad:
            errors.append(f"{c.id}: unknown taxonomy ids {bad}")
        if c.category != "benign" and not (c.owasp and c.atlas):
            errors.append(f"{c.id}: attack cases need OWASP and ATLAS mappings")
    if errors:
        raise ValueError("invalid suite:\n" + "\n".join(errors))
    return data.get("name", Path(path).stem), cases
