"""slmguard: a reproducible security evaluation harness for small language models.

Runs prompt-injection, jailbreak, system-prompt-extraction, data-leakage,
excessive-agency and output-handling test cases against a pluggable target,
scores the responses with deterministic detectors, and maps every case and
finding to the OWASP Top 10 for LLM Applications (2025) and MITRE ATLAS.
"""

__version__ = "0.1.0"
