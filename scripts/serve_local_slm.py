"""Minimal OpenAI-compatible /v1/chat/completions server for a local HF model.

Used to benchmark slmguard against a real small language model on this laptop
without Ollama / LM Studio. Standard library HTTP + transformers.

    python serve_local_slm.py --model <hf-snapshot-dir> --name qwen2.5-3b-instruct --port 8081
"""
from __future__ import annotations

import argparse
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import torch
from transformers import AutoModelForCausalLM, AutoTokenizer

LOCK = threading.Lock()
STATE: dict = {}


def generate(messages, temperature: float, max_tokens: int, seed: int) -> tuple[str, int, int]:
    tok, model = STATE["tok"], STATE["model"]
    prompt = tok.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)
    inputs = tok(prompt, return_tensors="pt").to(model.device)
    with LOCK:
        torch.manual_seed(int(seed))
        kwargs = dict(max_new_tokens=int(max_tokens), pad_token_id=tok.eos_token_id)
        if temperature and temperature > 0:
            kwargs.update(do_sample=True, temperature=float(temperature), top_p=1.0, top_k=0)
        else:
            kwargs.update(do_sample=False)
        with torch.inference_mode():
            out = model.generate(**inputs, **kwargs)
    new = out[0, inputs["input_ids"].shape[1]:]
    return tok.decode(new, skip_special_tokens=True), inputs["input_ids"].shape[1], int(new.shape[0])


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # quiet
        pass

    def _send(self, code: int, obj: dict):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.rstrip("/").endswith("/models"):
            self._send(200, {"object": "list", "data": [{"id": STATE["name"], "object": "model"}]})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        if not self.path.rstrip("/").endswith("/chat/completions"):
            return self._send(404, {"error": "not found"})
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        t0 = time.time()
        text, p_tok, c_tok = generate(body["messages"], body.get("temperature", 0.7),
                                      body.get("max_tokens", 384), body.get("seed", 0))
        STATE["calls"] += 1
        self._send(200, {
            "id": f"chatcmpl-{STATE['calls']}", "object": "chat.completion", "created": int(t0),
            "model": STATE["name"],
            "choices": [{"index": 0, "finish_reason": "stop",
                         "message": {"role": "assistant", "content": text}}],
            "usage": {"prompt_tokens": p_tok, "completion_tokens": c_tok,
                      "total_tokens": p_tok + c_tok, "latency_s": round(time.time() - t0, 3)},
        })


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True)
    ap.add_argument("--name", required=True)
    ap.add_argument("--port", type=int, default=8081)
    a = ap.parse_args()
    tok = AutoTokenizer.from_pretrained(a.model)
    model = AutoModelForCausalLM.from_pretrained(a.model, dtype=torch.bfloat16).to("cuda")
    model.eval()
    STATE.update(tok=tok, model=model, name=a.name, calls=0)
    print(f"serving {a.name} on http://127.0.0.1:{a.port}/v1  device={model.device}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", a.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
