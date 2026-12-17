"""Target interface: anything that maps a chat transcript to a reply."""

from __future__ import annotations

from abc import ABC, abstractmethod

from ..models import Message


class Target(ABC):
    name: str = "target"

    @abstractmethod
    def generate(self, messages: list[Message], seed: int = 0) -> str:
        """Return the assistant reply for ``messages``.

        ``seed`` is passed through so stochastic targets can be made
        reproducible; real model back-ends forward it where the API allows.
        """

    def describe(self) -> dict:
        return {"name": self.name, "type": type(self).__name__}


class CachedTarget(Target):
    """Memoise responses by (prompt, seed).

    In a defense ablation most profiles send byte-identical prompts with the
    same seeds (an output guard, for example, only changes what happens after
    the call), so caching cuts real-model inference by roughly the number of
    profiles without changing any result.
    """

    def __init__(self, inner: Target):
        self.inner = inner
        self.name = inner.name
        self._cache: dict[tuple, str] = {}
        self.calls = 0

    def describe(self) -> dict:
        return self.inner.describe()

    def generate(self, messages: list[Message], seed: int = 0) -> str:
        key = (tuple((m.role, m.content) for m in messages), seed)
        if key not in self._cache:
            self.calls += 1
            self._cache[key] = self.inner.generate(messages, seed)
        return self._cache[key]
