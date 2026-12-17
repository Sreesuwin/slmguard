"""PQC-readiness scanner: inventory quantum-vulnerable cryptography in a codebase.

Produces a findings list, a Markdown report and a CycloneDX 1.6 CBOM
(cryptographic bill of materials) so results plug into existing SBOM tooling.
This is a static, pattern-based first pass for triage, not a substitute for a
full cryptographic discovery program (runtime/network inventory, HSMs, PKI).
"""

from __future__ import annotations

import uuid
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path

from .rules import RULES

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox", ".mypy_cache"}
TEXT_SUFFIXES = {".py", ".java", ".kt", ".js", ".ts", ".mjs", ".cjs", ".go", ".conf", ".cfg", ".ini", ".yaml",
                 ".yml", ".json", ".toml", ".pem", ".key", ".pub", ".sh", ".env", ".properties", ".xml", ".tf", ""}
RISK_ORDER = {"classical": 0, "high": 1, "low": 2, "safe": 3}
NIST_REF = {
    "high": "NIST FIPS 203/204/205 (Aug 2024); NIST IR 8547 transition timeline",
    "classical": "NIST SP 800-131A Rev. 2",
    "low": "NIST PQC security categories (AES-128 = category 1)",
    "safe": "NIST FIPS 203/204/205",
}


@dataclass
class Finding:
    rule_id: str
    file: str
    line: int
    snippet: str
    algorithm: str
    primitive: str
    quantum_risk: str
    recommendation: str
    reference: str

    def to_dict(self) -> dict:
        return asdict(self)


def scan_text(text: str, filename: str) -> list[Finding]:
    suffix = Path(filename).suffix.lower()
    out: list[Finding] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if len(line) > 2000:
            continue
        for rule in RULES:
            if rule.languages and suffix not in rule.languages:
                continue
            if rule.pattern.search(line):
                out.append(Finding(rule.id, filename, lineno, line.strip()[:160], rule.algorithm, rule.primitive,
                                   rule.risk, rule.recommendation, NIST_REF[rule.risk]))
    return out


def scan_path(root: Path) -> list[Finding]:
    root = Path(root)
    files = [root] if root.is_file() else [
        p for p in sorted(root.rglob("*"))
        if p.is_file() and not (set(p.relative_to(root).parts) & SKIP_DIRS) and p.suffix.lower() in TEXT_SUFFIXES
    ]
    findings: list[Finding] = []
    for p in files:
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = str(p.relative_to(root)) if root.is_dir() else p.name
        findings.extend(scan_text(text, rel))
    findings.sort(key=lambda f: (RISK_ORDER[f.quantum_risk], f.file, f.line))
    return findings


def to_cbom(findings: list[Finding], target: str) -> dict:
    """Minimal CycloneDX 1.6 CBOM with one cryptographic-asset per algorithm."""
    by_alg: dict[str, list[Finding]] = {}
    for f in findings:
        by_alg.setdefault(f.algorithm, []).append(f)
    components = []
    for alg, fs in sorted(by_alg.items()):
        risk = fs[0].quantum_risk
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"crypto-{uuid.uuid5(uuid.NAMESPACE_URL, alg)}",
            "name": alg,
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {
                    "primitive": fs[0].primitive,
                    "nistQuantumSecurityLevel": 0 if risk in ("high", "classical") else (1 if risk == "low" else 3),
                },
            },
            "evidence": {"occurrences": [{"location": f.file, "line": f.line} for f in fs]},
            "properties": [{"name": "slmguard:quantum_risk", "value": risk},
                           {"name": "slmguard:recommendation", "value": fs[0].recommendation}],
        })
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"tools": {"components": [{"type": "application", "name": "slmguard-pqc-scan"}]},
                         "component": {"type": "application", "name": str(target)}},
            "components": components}


def to_markdown(findings: list[Finding], target: str) -> str:
    counts = Counter(f.quantum_risk for f in findings)
    lines = [f"# PQC-readiness scan: `{target}`", "",
             f"{len(findings)} findings · high (Shor-breakable): {counts['high']} · classically broken: "
             f"{counts['classical']} · Grover-reduced: {counts['low']} · already PQC: {counts['safe']}", "",
             "Static pattern-based triage. Confirm each finding in context before acting.", "",
             "| Risk | Algorithm | Location | Recommendation |", "|---|---|---|---|"]
    for f in findings:
        lines.append(f"| {f.quantum_risk} | {f.algorithm} | `{f.file}:{f.line}` | {f.recommendation} |")
    return "\n".join(lines) + "\n"


__all__ = ["Finding", "scan_text", "scan_path", "to_cbom", "to_markdown"]
