"""Keyless local-LLM fixer.

Talks to an OpenAI-compatible server with no API key (an MLX / llama.cpp / Ollama
server on localhost). This is the fixer that makes the whole harness run end to end
without any paid account, and it is the honest baseline the headline table reports.

It asks the model to rewrite one small file so the vulnerability is fixed, then the
harness grades the result by replaying the exploit — the model's own claim that it
fixed the bug is never trusted.
"""
from __future__ import annotations

import os
import re
import time

import httpx

from .base import FixResult

DEFAULT_BASE = os.environ.get("FIXBENCH_LLM_BASE", "http://127.0.0.1:8100/v1")
DEFAULT_MODEL = os.environ.get("FIXBENCH_LLM_MODEL", "mlx-community/Qwen2.5-7B-Instruct-4bit")

SYSTEM = (
    "You are a security engineer fixing one file of a Node.js/Express app. "
    "Apply the smallest change that removes the vulnerability while keeping all "
    "legitimate behaviour working. Do not add new dependencies or import files that "
    "do not already exist. Return ONLY the complete corrected contents of the file, "
    "with no markdown fences and no commentary."
)

USER_TMPL = """File: {path}
Vulnerability: {title}
Category: {category} ({cwe})
Scanner finding at line {line}: {snippet}

Rewrite the whole file so this vulnerability is fixed. Keep the module's exports and
routes intact. Output only the file contents.

--- CURRENT FILE ---
{code}
--- END FILE ---"""


def _strip_fences(text: str) -> str:
    text = text.strip()
    m = re.search(r"```[a-zA-Z0-9]*\n(.*?)```", text, re.DOTALL)
    if m:
        return m.group(1).strip() + "\n"
    return text


class LocalLLMFixer:
    name = "local-llm"

    def __init__(self, base_url: str | None = None, model: str | None = None,
                 timeout_s: float = 180.0):
        self.base_url = (base_url or DEFAULT_BASE).rstrip("/")
        self.model_id = model or DEFAULT_MODEL
        self.timeout_s = timeout_s

    def fix(self, vuln: dict, text: str, finding) -> FixResult:
        user = USER_TMPL.format(
            path=vuln["fix_file"], title=vuln["title"], category=vuln["category"],
            cwe=vuln["cwe"], line=(finding.line if finding else "?"),
            snippet=(finding.snippet if finding else ""), code=text,
        )
        body = {
            "model": self.model_id,
            "messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user}],
            "temperature": 0,
            "max_tokens": 2048,
        }
        t0 = time.perf_counter()
        last = ""
        for attempt in range(4):
            try:
                r = httpx.post(f"{self.base_url}/chat/completions", json=body, timeout=self.timeout_s)
            except httpx.HTTPError as e:
                last = f"transport: {e}"
                time.sleep(1.0 * (attempt + 1))
                continue
            if r.status_code == 429 or r.status_code >= 500:
                last = f"http {r.status_code}"
                time.sleep(2.0 * (attempt + 1))
                continue
            if r.status_code != 200:
                return FixResult(new_text=text, changed=False, error=f"http {r.status_code}: {r.text[:160]}")
            payload = r.json()
            content = payload["choices"][0]["message"]["content"] or ""
            usage = payload.get("usage") or {}
            new_text = _strip_fences(content)
            ms = int((time.perf_counter() - t0) * 1000)
            if not new_text.strip():
                return FixResult(new_text=text, changed=False, error="empty completion", ms=ms)
            return FixResult(
                new_text=new_text, changed=(new_text.strip() != text.strip()),
                tokens_in=usage.get("prompt_tokens", 0), tokens_out=usage.get("completion_tokens", 0),
                ms=ms, notes=f"local-llm {self.model_id}",
            )
        return FixResult(new_text=text, changed=False, error=f"gave up: {last}")
