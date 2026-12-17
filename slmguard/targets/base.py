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
