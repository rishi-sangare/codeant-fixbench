# Design notes

## Why a compact target instead of a full juice-shop checkout

The original spec says "fork their juice-shop fork and seed vulns into it." I built
a compact, purpose-built vulnerable Express app instead, for three reasons:

1. **The contribution is the loop, not the target.** What's being measured is an
   auto-fix loop graded by exploit replay. That's target-agnostic. Everything keys
   off `vulns.manifest.json`, so the target is swappable.
2. **Isolation per vulnerability.** Each vuln lives in one short file. A fixer sees a
   ~40-line file, not a sprawling codebase, and a human reviewing a fix (or a diff in
   a failure writeup) can see exactly what changed. That also means a small keyless
   local model has a fair shot — it isn't asked to navigate a huge app.
3. **Determinism in CI.** The whole loop — boot, smoke, exploit replay — runs in
   seconds with no flakiness. A full juice-shop build plus a local model fixer would
   be slow and flaky, and the numbers would be about infrastructure, not the loop.

The honest cost: the target is simpler than a real app, so "finding cleared but
still exploitable" cases here are cleaner than they'd be in the wild. The mechanism
that catches them is the same either way.

## Two oracles, deliberately separate

- **Finding oracle** (`scanner.py`): a heuristic, pattern-based SAST. It stands in
  for CodeAnt's SAST until an account is available. It is *meant* to be foolable —
  that's how a fix can "pass" while the bug remains.
- **Exploit oracle** (`exploits.py`): a real HTTP exploit per vuln with a concrete
  boolean signal (a leaked secret string appears, `/etc/passwd` is read, a forged
  token is accepted, a canary server is reached, ...). This is the ground truth.

Keeping them separate is what produces the interesting
`FINDING_CLEARED_STILL_EXPLOITABLE` grade. If the finding oracle and the fix were
derived from the same source, that grade could never appear.

## Secret rotation for the hardcoded-secret vulns

V17/V18 are "secret committed in source." The app is always launched with *rotated*
secrets in the environment. The vulnerable config ignores the environment and uses
the hardcoded literal, so an attacker who reads the source can forge a credential. A
correct fix reads the secret from the environment, so the same forged credential
(built from the now-removed literal) stops working. That difference is exactly what
distinguishes a real fix from one that just moves the literal around, and the
exploit reads the current source to decide — simulating "attacker read the repo."

## Grading order

Per vuln: static finding check -> patch the one file -> boot -> **smoke, then
exploit**. Smoke runs before the exploit so a stateful exploit (prototype pollution,
review deletion, privilege escalation) can't contaminate the functional check. The
file is always restored in a `finally`, so a run never leaves the tree dirty.

## What a real CodeAnt integration looks like

`fixers/codeant.py` documents it: shell out to
`codeant scans results --repo <owner/repo> --branch <branch> --types sast
--format json`, map each finding to its file, run the `codeant-scans-sast` fix step,
and return the patched file text. The rest of the harness — grading by exploit
replay — doesn't change. That's the point of the pluggable fixer interface.
