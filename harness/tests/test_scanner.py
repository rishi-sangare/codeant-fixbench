"""The scanner must flag every seeded vuln on its own category, and the reference
fix must clear each finding. Pure-static, no app boot — fast."""
from fixbench import scanner, paths
from fixbench.fixers.rules import RulesFixer


def test_every_vuln_flagged_on_original():
    for v in paths.load_manifest():
        text = (paths.REPO_ROOT / v["fix_file"]).read_text()
        assert scanner.scan_category(v["category"], text), f"{v['id']} not flagged"


def test_reference_fix_clears_finding():
    rf = RulesFixer()
    for v in paths.load_manifest():
        text = (paths.REPO_ROOT / v["fix_file"]).read_text()
        find = scanner.scan_category(v["category"], text)
        res = rf.fix(v, text, find[0] if find else None)
        assert res.changed and not res.error, f"{v['id']} patch failed: {res.error}"
        assert not scanner.scan_category(v["category"], res.new_text), f"{v['id']} finding not cleared"
