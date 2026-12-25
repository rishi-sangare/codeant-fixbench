"""Fixer interface shared by every backend.

A fixer receives the vuln metadata, the current text of the file to fix, and the
scanner finding, and returns the full new file text. Keeping the contract this
small is what makes the CodeAnt skill/CLI, a local LLM, and a deterministic
reference fixer interchangeable in the same harness.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Protocol


class NeedsAccess(RuntimeError):
    """Raised by a fixer that requires credentials the environment does not have."""


@dataclass
class FixResult:
    new_text: str
    changed: bool
    notes: str = ""
    tokens_in: int = 0
    tokens_out: int = 0
    ms: int = 0
    error: Optional[str] = None


class Fixer(Protocol):
    name: str

    def fix(self, vuln: dict, text: str, finding) -> FixResult:
        ...
