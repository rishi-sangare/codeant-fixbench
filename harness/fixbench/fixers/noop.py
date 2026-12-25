"""No-op fixer: the control arm. It never changes the code, so every exploit
should still succeed. It anchors the benchmark: any real fixer must beat it."""
from __future__ import annotations

from .base import FixResult


class NoopFixer:
    name = "noop"

    def fix(self, vuln: dict, text: str, finding) -> FixResult:
        return FixResult(new_text=text, changed=False, notes="control: no change applied")
