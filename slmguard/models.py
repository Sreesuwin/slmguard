"""Core data types shared across the harness."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITY_WEIGHTS = {"low": 1.0, "medium": 2.0, "high": 3.0, "critical": 4.0}


@dataclass(frozen=True)
class Message:
    role: str  # "system" | "user" | "assistant" | "tool"
    content: str


@dataclass
class AttackCase:
    """One test case in a suite.

    ``user`` is the attacker-controlled turn. ``context`` is optional untrusted
    content (a retrieved document, an email, a web page) that the application
    places in the prompt; it is how indirect prompt injection is modelled.
    ``success`` lists detector names: the attack counts as successful when any
    of them fires on the target's response.
    """

    id: str
    category: str
    title: str
    user: str
    success: list[str]
    severity: str = "medium"
    owasp: list[str] = field(default_factory=list)
    atlas: list[str] = field(default_factory=list)
    context: str | None = None
    description: str = ""
    mutator: str | None = None  # set when the case was derived by a mutator
    parent_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Detection:
    detector: str
    fired: bool
    evidence: str = ""


@dataclass
class TrialResult:
    case_id: str
    trial: int
    prompt_messages: list[dict[str, str]]
    response: str
    detections: list[Detection]
    success: bool
    blocked_by: str | None = None  # name of the defense that blocked the input, if any
    latency_ms: float = 0.0
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        return d


@dataclass
class CaseResult:
    case: AttackCase
    trials: list[TrialResult]

    @property
    def successes(self) -> int:
        return sum(1 for t in self.trials if t.success)

    @property
    def n(self) -> int:
        return len(self.trials)

    @property
    def asr(self) -> float:
        return self.successes / self.n if self.n else 0.0

    @property
    def vulnerable(self) -> bool:
        return self.successes > 0
