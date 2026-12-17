"""Target registry. Spec strings: ``simulated``, ``openai:<model>[@<base_url>]``, ``hf:<model>``."""

from __future__ import annotations

from .base import Target
from .simulated import SimulatedProfile, SimulatedSLM


def make_target(spec: str, temperature: float = 0.7) -> Target:
    if spec in ("simulated", "sim"):
        return SimulatedSLM()
    if spec.startswith("openai:"):
        from .openai_compat import OpenAICompatTarget

        rest = spec[len("openai:"):]
        model, _, url = rest.partition("@")
        return OpenAICompatTarget(model, base_url=url or "http://localhost:11434/v1", temperature=temperature)
    if spec.startswith("hf:"):
        from .hf_local import HFLocalTarget

        return HFLocalTarget(spec[3:], temperature=temperature)
    raise ValueError(f"unknown target spec: {spec!r}")


__all__ = ["Target", "SimulatedSLM", "SimulatedProfile", "make_target"]
