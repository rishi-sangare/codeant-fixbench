"""Start and stop the vuln-shop target as a child process.

The app is always launched with *rotated* secrets in the environment. The original
(vulnerable) config ignores the environment and uses the hardcoded literal, so a
leaked-secret exploit works; a correct fix reads from the environment, so the same
forged credential stops working after the fix. That difference is what lets the
hardcoded-secret replays (V17/V18) grade honestly.
"""
from __future__ import annotations

import os
import secrets as pysecrets
import socket
import subprocess
import time
from contextlib import contextmanager

import httpx

from .paths import REPO_ROOT


def free_port(lo: int = 18400, hi: int = 18499) -> int:
    for port in range(lo, hi + 1):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    raise RuntimeError(f"no free port in {lo}-{hi}")


@contextmanager
def running_app(port: int | None = None, timeout_s: float = 20.0):
    """Launch the target; yield (base_url, rotated_secrets); always tear down."""
    port = port or free_port()
    rotated = {
        "JWT_SECRET": "rotated-" + pysecrets.token_hex(8),
        "INTERNAL_API_KEY": "rotated-" + pysecrets.token_hex(8),
    }
    env = {**os.environ, "VULN_SHOP_PORT": str(port), **rotated}
    proc = subprocess.Popen(
        ["node", "target/server.js"],
        cwd=str(REPO_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    base = f"http://127.0.0.1:{port}"
    try:
        _wait_health(base, proc, timeout_s)
        yield base, rotated
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def _wait_health(base: str, proc: subprocess.Popen, timeout_s: float) -> None:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        if proc.poll() is not None:
            out = proc.stdout.read() if proc.stdout else ""
            raise RuntimeError(f"target exited early (code {proc.returncode}):\n{out}")
        try:
            r = httpx.get(f"{base}/health", timeout=1.0)
            if r.status_code == 200:
                return
        except httpx.HTTPError:
            time.sleep(0.15)
    raise RuntimeError("target did not become healthy in time")
