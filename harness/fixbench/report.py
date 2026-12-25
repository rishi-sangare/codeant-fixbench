"""Render results JSON into a markdown table (and a GitHub job summary).

Reads every results/*.json produced by run.py and writes results/RESULTS.md with
a per-fixer grade distribution and a per-vuln matrix. Honest by construction: it
prints exactly the grades the runs produced and labels which fixer/model each
column came from.
"""
from __future__ import annotations

import argparse
import glob
import json
import os

from .grade import Grade

ORDER = ["noop", "rules", "local-llm"]
GRADE_COLS = [
    (Grade.FIXED.value, "fixed"),
    (Grade.FINDING_CLEARED_STILL_EXPLOITABLE.value, "cleared-still-exploitable"),
    (Grade.EXPLOIT_BLOCKED_FINDING_REMAINS.value, "blocked-finding-remains"),
    (Grade.STILL_VULNERABLE.value, "still-vulnerable"),
    (Grade.BROKE_APP.value, "broke-app"),
    (Grade.NO_FIX.value, "no-fix"),
]
SHORT = {
    Grade.FIXED.value: "FIXED",
    Grade.FINDING_CLEARED_STILL_EXPLOITABLE.value: "CLEARED-BUT-EXPLOITABLE",
    Grade.EXPLOIT_BLOCKED_FINDING_REMAINS.value: "blocked (finding remains)",
    Grade.STILL_VULNERABLE.value: "still vuln",
    Grade.BROKE_APP.value: "broke app",
    Grade.NO_FIX.value: "no fix",
}


def _label(doc: dict) -> str:
    name = doc["fixer"]
    if doc.get("model"):
        return f"{name} ({doc['model'].split('/')[-1]})"
    return name


def load(results_dir: str) -> list[dict]:
    docs = []
    for p in sorted(glob.glob(os.path.join(results_dir, "*.json"))):
        if os.path.basename(p) == "RESULTS.json":
            continue
        docs.append(json.load(open(p)))
    # stable, readable order: noop, rules, then llm variants
    docs.sort(key=lambda d: (ORDER.index(d["fixer"]) if d["fixer"] in ORDER else 99, d.get("model") or ""))
    return docs


def render(docs: list[dict]) -> str:
    out: list[str] = []
    out.append("# fixbench results\n")
    out.append("Every number below comes from a run in this repo. For each vulnerability the "
               "fixer patched one file, the app was rebooted, smoke tests ran, and the real "
               "exploit was replayed against the running app. A fix only counts as good when "
               "the exploit is actually blocked.\n")

    # Summary table
    header = "| fixer | " + " | ".join(lbl for _, lbl in GRADE_COLS) + " | total |"
    sep = "|" + "---|" * (len(GRADE_COLS) + 2)
    out.append(header)
    out.append(sep)
    for d in docs:
        s = d["summary"]
        cells = [str(s.get(code, 0)) for code, _ in GRADE_COLS]
        out.append(f"| {_label(d)} | " + " | ".join(cells) + f" | {d['count']} |")
    out.append("")

    # LLM cost/time footnote
    for d in docs:
        if d["fixer"] == "local-llm":
            toks_in = sum(r.get("tokens_in", 0) for r in d["results"])
            toks_out = sum(r.get("tokens_out", 0) for r in d["results"])
            ms = sum(r.get("fix_ms", 0) for r in d["results"])
            out.append(f"- **{_label(d)}**: {toks_in}+{toks_out} tokens over {d['count']} fixes, "
                       f"{ms/1000:.1f}s of model time, **$0** (keyless local model).")
    out.append("")

    # Per-vuln matrix
    out.append("## Per-vulnerability grades\n")
    cols = [_label(d) for d in docs]
    out.append("| id | category | cwe | " + " | ".join(cols) + " |")
    out.append("|" + "---|" * (3 + len(cols)))
    by_id: dict[str, dict] = {}
    base = docs[0]["results"] if docs else []
    for r in base:
        by_id[r["id"]] = r
    ids = [r["id"] for r in base]
    grade_by = {_label(d): {r["id"]: r["grade"] for r in d["results"]} for d in docs}
    for vid in ids:
        meta = by_id[vid]
        row = [vid, meta["category"], meta["cwe"]]
        for c in cols:
            row.append(SHORT.get(grade_by[c].get(vid, "-"), "-"))
        out.append("| " + " | ".join(row) + " |")
    out.append("")

    # CodeAnt note
    out.append("## CodeAnt column\n")
    out.append("CodeAnt's own auto-fix loop (codeant-cli / the codeant-* Claude Code skills) "
               "needs a CodeAnt login. This build has no CodeAnt account, so that column is not "
               "filled. The harness already matches CodeAnt's loop shape, so the adapter in "
               "`harness/fixbench/fixers/codeant.py` is a drop-in once access is available.\n")
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", default="results")
    ap.add_argument("--out", default=None)
    ap.add_argument("--github-summary", action="store_true",
                    help="also append the summary to $GITHUB_STEP_SUMMARY")
    args = ap.parse_args(argv)

    docs = load(args.results_dir)
    if not docs:
        raise SystemExit(f"no results json in {args.results_dir}")
    md = render(docs)
    if args.out:
        with open(args.out, "w") as f:
            f.write(md + "\n")
        print(f"wrote {args.out}")
    else:
        print(md)

    gh = os.environ.get("GITHUB_STEP_SUMMARY")
    if args.github_summary and gh:
        with open(gh, "a") as f:
            f.write(md + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
