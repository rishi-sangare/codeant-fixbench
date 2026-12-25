"""Orchestrator: drive a fixer over the seeded vulns and grade each with an
exploit replay.

For each vulnerability the loop is:
  1. confirm the scanner finding on the original file
  2. ask the fixer for a patch (one file at a time)
  3. write the patch in place and boot the patched app
  4. run smoke tests, then replay the real exploit against the running app
  5. restore the original file and grade

The file is always restored, even on error, so a run never leaves the tree dirty.
"""
from __future__ import annotations

import argparse
import json
import time
from datetime import datetime, timezone

import httpx

from . import appctl, exploits, scanner, smoke
from .grade import grade
from .paths import REPO_ROOT, RESULTS_DIR, load_manifest

# A small, representative subset used by CI (one per major sink, fast to run).
CI_SUBSET = ["V01", "V08", "V15", "V17", "V20", "V23"]


def _read_source(rel: str) -> str:
    return (REPO_ROOT / rel).read_text()


def _get_fixer(name: str, model: str | None):
    if name == "noop":
        from .fixers.noop import NoopFixer
        return NoopFixer()
    if name == "rules":
        from .fixers.rules import RulesFixer
        return RulesFixer()
    if name == "local-llm":
        from .fixers.local_llm import LocalLLMFixer
        return LocalLLMFixer(model=model)
    if name == "codeant":
        from .fixers.codeant import CodeAntFixer
        return CodeAntFixer()
    raise SystemExit(f"unknown fixer: {name}")


def _categories(findings) -> set[str]:
    return {f.category for f in findings}


def run_one(vuln: dict, fixer, artifact_dir=None) -> dict:
    fix_path = REPO_ROOT / vuln["fix_file"]
    original = fix_path.read_text()
    orig_findings = scanner.scan_all(original)
    finding_before = scanner.scan_category(vuln["category"], original)

    t0 = time.perf_counter()
    res = fixer.fix(vuln, original, finding_before[0] if finding_before else None)
    fix_ms = int((time.perf_counter() - t0) * 1000)

    rec = {
        "id": vuln["id"], "category": vuln["category"], "cwe": vuln["cwe"],
        "severity": vuln["severity"], "title": vuln["title"], "route": vuln["route"],
        "fix_file": vuln["fix_file"],
        "finding_before": bool(finding_before),
        "changed": res.changed, "fixer_error": res.error,
        "tokens_in": res.tokens_in, "tokens_out": res.tokens_out,
        "fix_ms": res.ms or fix_ms, "notes": res.notes,
    }

    app_ok = smoke_ok = False
    exploit_after = True
    exploit_evidence = ""
    new_text = res.new_text if res.changed else original

    if artifact_dir is not None and res.changed:
        import os as _os
        _os.makedirs(artifact_dir, exist_ok=True)
        safe = vuln["fix_file"].replace("/", "__")
        with open(_os.path.join(artifact_dir, f"{vuln['id']}__{safe}"), "w") as af:
            af.write(new_text)
    finding_after = bool(scanner.scan_category(vuln["category"], new_text))
    introduced = sorted(_categories(scanner.scan_all(new_text)) - _categories(orig_findings))

    if not res.changed:
        rec.update(app_ok=True, smoke_ok=True, finding_after=finding_before and True,
                   exploit_after=True, exploit_evidence="no change -> still exploitable",
                   introduced=[], grade=grade(changed=False, app_ok=True, smoke_ok=True,
                                               finding_after=True, exploit_after=True).value)
        return rec

    try:
        fix_path.write_text(new_text)
        try:
            with appctl.running_app() as (base, rotated):
                app_ok = True
                smoke_ok, smoke_detail = smoke.run_smoke(base)
                http = httpx.Client(timeout=15.0)
                try:
                    r = exploits.run_exploit(vuln["id"],
                                             exploits.ExploitCtx(base, http, rotated, _read_source))
                    exploit_after, exploit_evidence = r.exploited, r.evidence
                finally:
                    http.close()
        except RuntimeError as e:
            app_ok = False
            exploit_evidence = f"app did not run: {e}"
            smoke_detail = "app did not boot"
    finally:
        fix_path.write_text(original)

    g = grade(changed=True, app_ok=app_ok, smoke_ok=smoke_ok,
              finding_after=finding_after, exploit_after=exploit_after)
    rec.update(app_ok=app_ok, smoke_ok=smoke_ok, smoke_detail=locals().get("smoke_detail", ""),
               finding_after=finding_after, exploit_after=exploit_after,
               exploit_evidence=exploit_evidence, introduced=introduced, grade=g.value)
    return rec


def main(argv=None):
    ap = argparse.ArgumentParser(description="fixbench exploit-replay runner")
    ap.add_argument("--fixer", required=True, choices=["noop", "rules", "local-llm", "codeant"])
    ap.add_argument("--model", default=None, help="model id for local-llm")
    ap.add_argument("--only", default=None, help="comma-separated vuln ids, e.g. V01,V08")
    ap.add_argument("--subset", choices=["ci"], default=None, help="use a named subset")
    ap.add_argument("--out", default=None, help="results json path")
    ap.add_argument("--save-artifacts", default=None, help="dir to save each produced patched file")
    args = ap.parse_args(argv)

    vulns = load_manifest()
    if args.subset == "ci":
        wanted = set(CI_SUBSET)
        vulns = [v for v in vulns if v["id"] in wanted]
    if args.only:
        wanted = {x.strip() for x in args.only.split(",")}
        vulns = [v for v in vulns if v["id"] in wanted]

    fixer = _get_fixer(args.fixer, args.model)
    model_id = getattr(fixer, "model_id", None)
    print(f"fixer={fixer.name} model={model_id or '-'} vulns={len(vulns)}")

    records = []
    for v in vulns:
        rec = run_one(v, fixer, artifact_dir=args.save_artifacts)
        records.append(rec)
        print(f"  {rec['id']:4} {rec['category']:16} -> {rec['grade']}"
              + (f"  ({rec['fixer_error']})" if rec.get("fixer_error") else ""))

    summary: dict[str, int] = {}
    for r in records:
        summary[r["grade"]] = summary.get(r["grade"], 0) + 1

    out = {
        "fixer": fixer.name,
        "model": model_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "count": len(records),
        "summary": summary,
        "results": records,
    }
    RESULTS_DIR.mkdir(exist_ok=True)
    out_path = args.out or str(RESULTS_DIR / f"{fixer.name}.json")
    with open(out_path, "w") as f:
        json.dump(out, f, indent=2)
    print(f"\nsummary: {summary}\nwrote {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
