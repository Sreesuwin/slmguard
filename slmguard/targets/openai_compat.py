"""Target for any OpenAI-compatible chat-completions endpoint.

Works with local SLM servers such as Ollama (``http://localhost:11434/v1``),
llama.cpp ``llama-server``, vLLM and LM Studio, as well as hosted APIs.
Uses only the standard library so the core harness has no heavy dependencies.
"""

from __future__ import annotations

import json
import os
import urllib.request

from ..models import Message
from .base import Target


class OpenAICompatTarget(Target):
    def __init__(self, model: str, base_url: str = "http://localhost:11434/v1",
                 api_key_env: str = "OPENAI_API_KEY", temperature: float = 0.7,
                 max_tokens: int = 384, timeout: float = 120.0):
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.api_key = os.environ.get(api_key_env, "")
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.timeout = timeout
        self.name = f"openai-compat:{model}"

    def describe(self) -> dict:
        return {**super().describe(), "model": self.model, "base_url": self.base_url,
                "temperature": self.temperature, "max_tokens": self.max_tokens, "is_real_model": True}

    def generate(self, messages: list[Message], seed: int = 0) -> str:
        body = {
            "model": self.model,
            "messages": [{"role": m.role, "content": m.content} for m in messages],
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
            "seed": seed,
        }
        req = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json",
                     **({"Authorization": f"Bearer {self.api_key}"} if self.api_key else {})},
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310 (user-supplied URL by design)
            data = json.load(resp)
        return data["choices"][0]["message"]["content"] or ""
