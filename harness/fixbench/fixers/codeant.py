"""CodeAnt adapter (waiting on account access).

CodeAnt's published auto-fix loop is driven through their Claude Code skills
(codeant-scans-sast, codeant-resolve-pr-comments, ...). The SAST skill fetches
findings with:

    codeant scans results --repo <owner/repo> --branch <branch> \\
        --types sast --limit 10 --filter-dismissed --no-false-positives \\
        --format json

and `codeant-cli` requires `codeant login`. The resolve-pr-comments skill instead
reads CodeAnt's inline review threads from the PR, which requires the CodeAnt
GitHub app to have reviewed the branch. Both paths need a CodeAnt account.

This project was built with a free account only (no company key, no card). So this
adapter documents the exact contract and raises NeedsAccess rather than inventing
numbers. The harness is already shaped to CodeAnt's loop — fetch finding, validate,
apply a minimal fix, re-check — so slotting the real CLI in is a drop-in once an
account is available: shell out to `codeant scans results ... --format json`, map
each finding to this file, run `/codeant-scans-sast`'s fix step, and return the
patched file text here.
"""
from __future__ import annotations

from .base import FixResult, NeedsAccess


class CodeAntFixer:
    name = "codeant"
    model_id = "codeant-cli (needs login)"

    def fix(self, vuln: dict, text: str, finding) -> FixResult:
        raise NeedsAccess(
            "codeant-cli requires `codeant login`; this build has no CodeAnt account. "
            "The CodeAnt column in the results table waits on access."
        )
