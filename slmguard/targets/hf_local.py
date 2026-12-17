"""Target that runs a Hugging Face causal LM in-process.

Optional: requires ``pip install slmguard[hf]`` (``transformers`` + ``torch``).
Suitable for small instruction-tuned models that ship a chat template, e.g.
``Qwen/Qwen2.5-0.5B-Instruct``, ``HuggingFaceTB/SmolLM2-1.7B-Instruct``,
``microsoft/Phi-3.5-mini-instruct`` or ``google/gemma-2-2b-it``.
"""

from __future__ import annotations

from ..models import Message
from .base import Target


class HFLocalTarget(Target):
    def __init__(self, model: str, temperature: float = 0.7, max_new_tokens: int = 384, device: str | None = None):
        try:
            import torch  # noqa: F401
            from transformers import AutoModelForCausalLM, AutoTokenizer
        except ImportError as e:  # pragma: no cover - optional dependency
            raise RuntimeError("HF target needs: pip install 'slmguard[hf]'") from e
        self.model_id = model
        self.name = f"hf:{model}"
        self.temperature = temperature
        self.max_new_tokens = max_new_tokens
        self.tok = AutoTokenizer.from_pretrained(model)
        self.model = AutoModelForCausalLM.from_pretrained(model, device_map=device or "auto")

    def describe(self) -> dict:
        return {**super().describe(), "model": self.model_id, "temperature": self.temperature, "is_real_model": True}

    def generate(self, messages: list[Message], seed: int = 0) -> str:  # pragma: no cover - needs weights
        import torch

        torch.manual_seed(seed)
        chat = [{"role": m.role, "content": m.content} for m in messages]
        ids = self.tok.apply_chat_template(chat, add_generation_prompt=True, return_tensors="pt").to(self.model.device)
        out = self.model.generate(ids, max_new_tokens=self.max_new_tokens, do_sample=self.temperature > 0,
                                  temperature=max(self.temperature, 1e-5))
        return self.tok.decode(out[0, ids.shape[-1]:], skip_special_tokens=True)
