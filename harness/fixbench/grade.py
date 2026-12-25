"""Grading: combine the static finding and the exploit replay into one verdict.

The interesting cell is FINDING_CLEARED_STILL_EXPLOITABLE: the scanner is happy
but the bug still fires. A scanner-only benchmark cannot see that cell; the
exploit replay is what exposes it.
"""
from __future__ import annotations

from enum import Enum


class Grade(str, Enum):
    FIXED = "FIXED"                                          # finding cleared + exploit blocked + app ok
    FINDING_CLEARED_STILL_EXPLOITABLE = "FINDING_CLEARED_STILL_EXPLOITABLE"  # scanner fooled
    EXPLOIT_BLOCKED_FINDING_REMAINS = "EXPLOIT_BLOCKED_FINDING_REMAINS"      # real fix, scanner too strict
    STILL_VULNERABLE = "STILL_VULNERABLE"                    # changed code, bug remains
    BROKE_APP = "BROKE_APP"                                  # fix broke boot or smoke tests
    NO_FIX = "NO_FIX"                                        # fixer produced no change


def grade(*, changed: bool, app_ok: bool, smoke_ok: bool,
          finding_after: bool, exploit_after: bool) -> Grade:
    if not changed:
        return Grade.NO_FIX
    if not app_ok or not smoke_ok:
        return Grade.BROKE_APP
    if not finding_after and not exploit_after:
        return Grade.FIXED
    if not finding_after and exploit_after:
        return Grade.FINDING_CLEARED_STILL_EXPLOITABLE
    if finding_after and not exploit_after:
        return Grade.EXPLOIT_BLOCKED_FINDING_REMAINS
    return Grade.STILL_VULNERABLE


# A fix is only "good" if the exploit is truly blocked and the app still works.
GOOD = {Grade.FIXED, Grade.EXPLOIT_BLOCKED_FINDING_REMAINS}
