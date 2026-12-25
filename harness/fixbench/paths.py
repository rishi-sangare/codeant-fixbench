"""Filesystem anchors for the harness (repo root, target, manifest)."""
from __future__ import annotations

import json
from pathlib import Path

# harness/fixbench/paths.py -> repo root is two parents up from the package dir.
REPO_ROOT = Path(__file__).resolve().parents[2]
TARGET_DIR = REPO_ROOT / "target"
MANIFEST = REPO_ROOT / "vulns.manifest.json"
RESULTS_DIR = REPO_ROOT / "results"


def load_manifest() -> list[dict]:
    data = json.loads(MANIFEST.read_text())
    return data["vulns"]


def vuln_by_id(vid: str) -> dict:
    for v in load_manifest():
        if v["id"] == vid:
            return v
    raise KeyError(vid)
