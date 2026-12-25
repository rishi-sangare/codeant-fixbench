"""The CI regression gate.

Runs the exploit-replay harness on a representative subset with the deterministic
reference fixer and asserts every fix is genuinely good: the exploit is blocked and
the app still works. If a fixer change reintroduces an exploitable path, the matching
grade stops being GOOD and this test fails -> CI goes red. Reverting makes it green.
"""
import pytest

from fixbench import paths
from fixbench.run import CI_SUBSET, run_one
from fixbench.grade import GOOD
from fixbench.fixers.rules import RulesFixer


@pytest.mark.parametrize("vid", CI_SUBSET)
def test_reference_fix_blocks_exploit(vid):
    vuln = paths.vuln_by_id(vid)
    rec = run_one(vuln, RulesFixer())
    assert rec["grade"] in {g.value for g in GOOD}, (
        f"{vid}: grade={rec['grade']} finding_after={rec.get('finding_after')} "
        f"exploit_after={rec.get('exploit_after')} evidence={rec.get('exploit_evidence')}"
    )
    # Belt and braces: the exploit must be blocked and the app must still work.
    assert rec["exploit_after"] is False, f"{vid} still exploitable: {rec.get('exploit_evidence')}"
    assert rec["smoke_ok"] is True, f"{vid} broke the app: {rec.get('smoke_detail')}"
