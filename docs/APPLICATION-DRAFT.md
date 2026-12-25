# Application draft — CodeAnt AI (SWE)

> Draft for Rishi to review and send. Not sent by the harness. Every number here
> comes from the run in this repo; swap in the final table once the second model
> run lands. Roles are Remote, India (codeant.ai/careers).

## Short outreach hook

Subject: an exploit-replay benchmark for your auto-fix loop

I built a small benchmark for the kind of auto-fix loop CodeAnt ships. It seeds 28
labelled vulns into an Express app (SQLi, XSS, path traversal, SSRF, IDOR, command
injection, hardcoded secrets, broken auth, and more), then for every fix it replays
a real exploit against the patched app instead of trusting that the scanner finding
went away.

Running it with a keyless local 7B model as the fixer, it blocked 21 of 28 exploits
and caught 2 cases where the fix cleared the finding but the bug was still
exploitable (a path traversal and a command injection, one of which even introduced
a new finding). The control with no fixer is 0 of 28; a reference fixer is 28 of 28.

I couldn't run your own skills end to end because codeant-cli needs a login I don't
have, so that column is wired up and waiting on access. Everything else runs with no
key, and CI replays the exploits as a regression gate. Repo:
github.com/rishi-sangare/codeant-fixbench.

## Why CodeAnt (for a cover note)

Security is your biggest line now, and that's the part of the work I actually enjoy.
Most of my security work has been the unglamorous kind: tracking down cross-tenant
authorization gaps and fixing them at every call site, auditing RLS and SECURITY
DEFINER paths, and chasing payment exploits, then writing them up pen-test style so
the fix is obvious. The thing I kept running into is that "the scanner is clean" and
"the bug is gone" are not the same sentence. A fix that quiets a finding but leaves
the exploit working is worse than no fix, because now nobody's looking.

So when I read what your auto-fix skills do (fetch findings, apply a minimal fix,
re-run), the question I wanted answered was: how often does the loop clear the
finding without actually closing the hole? fixbench is my attempt to measure that
honestly. It's not a clone of your loop, it's a harness to grade one, and the fixer
is pluggable so your CLI drops straight in.

I'd rather show the thing than talk about it. The repo has a 90-second demo and three
failure writeups with diffs.

— Rishi
