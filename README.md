# codeant-fixbench

Security auto-fixers are often judged by whether the scanner warning goes away. This benchmark also replays the original exploit after the fix, and records where the two disagree.

28 planted vulnerabilities in one small Express app. One file per bug, one exploit per bug.

| Fixer | Exploit blocked | Warning cleared, exploit still works |
|---|---|---|
| Does nothing (control) | 0 of 28 | 0 |
| Hand-written reference fixes | 28 of 28 | 0 |
| Qwen2.5 7B | 22 of 28 | 1 |
| Qwen2.5 Coder 1.5B | 17 of 28 | 4 |

One run per model. "Blocked" means this exploit stopped working, not that the code is safe.

Independent project, not affiliated with CodeAnt. CodeAnt's own tool has not been run here.

The loop, per vulnerability:

1. A scanner reports a finding on a deliberately vulnerable file.
2. A pluggable *fixer* patches that one file.
3. The patched app is rebooted and smoke-tested.
4. The original, working exploit is replayed against the running app.
5. The result is graded on two axes: was the finding cleared, and was the exploit
   actually blocked.

The gap between those two axes is the whole point. A fix can make a scanner happy
and leave the bug wide open. A scanner-only benchmark can't see that. This one
replays the exploit, so it can.

This is built as an independent measurement of the kind of auto-fix loop CodeAnt
ships (the `codeant-scans-sast` / `codeant-resolve-pr-comments` skills that fetch
findings, apply a minimal fix, and re-check). It is not a clone of that loop; it's
a harness to grade one.

## What's in here

```
target/                 vuln-shop: a compact, deliberately vulnerable Express app
  src/vulns/V01..V28     one self-contained vulnerability per file
  config/, lib/          hardcoded secrets and a JWT helper the vulns rely on
vulns.manifest.json      the authoritative list of the 28 seeded vulns
harness/fixbench/
  scanner.py             heuristic SAST: the finding oracle
  exploits.py            one real localhost exploit per vuln: the ground-truth oracle
  smoke.py               functional checks a fix must not break
  fixers/                noop, rules (reference), local-llm, codeant
  grade.py               the 2x2 grading
  run.py                 the orchestrator
  report.py              renders results/*.json into a table
.github/workflows/       CI: exploit-replay on a subset, as a regression gate
docs/                    90-second demo script, design notes, 3 failure cases
```

### The target

`target/` is a small Express app (`vuln-shop`) with **28 labelled vulnerabilities**,
one per file under `target/src/vulns/`, across 16 categories:

SQL injection, reflected/stored XSS, path traversal, SSRF, IDOR, command injection,
hardcoded secrets, broken auth (JWT `alg:none`, missing authorization), mass
assignment, open redirect, `eval` RCE, prototype pollution, info exposure, insecure
CORS, unrestricted upload, and CSRF.

It's a compact purpose-built target rather than a full juice-shop checkout on
purpose: it keeps each vulnerability isolated in one short file (so a fixer, and a
reviewer, can see exactly what changed), and it lets the whole exploit-replay loop
run deterministically in CI in seconds. The harness is target-agnostic: the
scanner, exploits, fixers and grader key off `vulns.manifest.json`, so a larger
target can be plugged in the same way. See
[docs/DESIGN.md](docs/DESIGN.md) for the trade-off.

Every exploit is confined to the localhost target. `vuln-shop` is a deliberately
vulnerable training app. Never deploy it.

## The grading

For each vuln the harness records whether the **finding** cleared and whether the
**exploit** was blocked, then grades:

| finding cleared? | exploit blocked? | grade |
|---|---|---|
| yes | yes | `FIXED` |
| **yes** | **no** | **`FINDING_CLEARED_STILL_EXPLOITABLE`**, the scanner was fooled |
| no | yes | `EXPLOIT_BLOCKED_FINDING_REMAINS`, real fix, scanner too strict |
| no | no | `STILL_VULNERABLE` |

Plus `BROKE_APP` (the patch broke boot or the smoke tests) and `NO_FIX` (the fixer
changed nothing). Only `FIXED` and `EXPLOIT_BLOCKED_FINDING_REMAINS` count as good.

## Fixers

The fixer is pluggable behind a one-method interface (`fix(vuln, file_text, finding)
-> new_file_text`), so very different backends are interchangeable:

- **`noop`**, the control. Changes nothing, so every exploit should still fire. If
  a fixer can't beat this, it's doing nothing.
- **`rules`**, a deterministic reference fixer with a hand-written correct patch per
  vuln. It's the achievable ceiling and the fixer CI uses (no key, no model needed).
- **`local-llm`**, a keyless local model (MLX / llama.cpp / Ollama, OpenAI-compatible,
  no API key). This is what makes the harness run end to end with no account, and
  it's the honest baseline the headline table reports.
- **`codeant`**, an adapter for CodeAnt's own CLI/skills. It documents the exact
  `codeant scans results ... --format json` contract and raises `NeedsAccess`,
  because this build has no CodeAnt account (see below).

## Results

<!-- RESULTS:BEGIN -->
From the runs in this repo (exploit replayed against every patched app):

| fixer | fixed | cleared-still-exploitable | blocked-finding-remains | still-vulnerable | broke-app | no-fix | total |
|---|---|---|---|---|---|---|---|
| noop (control) | 0 | 0 | 0 | 0 | 0 | 28 | 28 |
| rules (reference) | 28 | 0 | 0 | 0 | 0 | 0 | 28 |
| local-llm, Qwen2.5-7B-Instruct-4bit | 16 | 1 | 6 | 5 | 0 | 0 | 28 |
| local-llm, Qwen2.5-Coder-1.5B-Instruct-bf16 | 12 | 4 | 5 | 3 | 1 | 3 | 28 |

Reading it:

- The **control** leaves all 28 exploitable; the **reference** fixer blocks all 28.
  Those two bracket what's possible.
- The **7B** model blocked the exploit on 22 of 28 (16 clean fixes + 6 where it
  blocked the bug but the scanner finding lingered). It left 6 exploitable, and on
  **1** (V09, path traversal) it cleared the scanner finding while the exploit still
  worked, the case a scanner-only check would score as fixed. On V16 it fixed the
  command injection but **introduced** a new path traversal.
- The **1.5B** model is visibly weaker: **4** finding-cleared-still-exploitable, one
  patch that broke the app, and three it didn't touch.
- Both local models are **keyless and $0** (an MLX server on localhost); numbers,
  tokens and wall time are in [results/RESULTS.md](results/RESULTS.md).

Three of these are written up with diffs in [docs/failures/](docs/failures/).
<!-- RESULTS:END -->

Full generated table, including the per-vulnerability matrix and the exact model
each number came from: [results/RESULTS.md](results/RESULTS.md).

### The CodeAnt column waits on access

CodeAnt's auto-fix loop runs through `codeant-cli` (`codeant scans results ...`,
which needs `codeant login`) or through CodeAnt's inline PR review threads (which
need the CodeAnt GitHub app to have reviewed the branch). Both need a CodeAnt
login, which this build doesn't have. So the CodeAnt column is left empty rather
than guessed. The harness is
already shaped to CodeAnt's loop, so `harness/fixbench/fixers/codeant.py` is a
drop-in once access is available.

## Run it yourself

```bash
# target deps
npm install

# python harness
cd harness && uv venv && uv pip install -e ".[dev]"

# control + reference fixer (no key, no model)
uv run python -m fixbench.run --fixer noop
uv run python -m fixbench.run --fixer rules

# keyless local LLM (point at any OpenAI-compatible server)
FIXBENCH_LLM_BASE=http://127.0.0.1:8100/v1 \
FIXBENCH_LLM_MODEL=mlx-community/Qwen2.5-7B-Instruct-4bit \
  uv run python -m fixbench.run --fixer local-llm --out ../results/local-llm-7b.json

# render the table
uv run python -m fixbench.report --results-dir ../results --out ../results/RESULTS.md
```

Run one vuln with `--only V17`, or the CI subset with `--subset ci`.

## CI and the regression gate

`.github/workflows/fixbench.yml` boots the target and runs the exploit-replay
harness on a 6-vuln subset with the deterministic reference fixer, then asserts
every subset vuln is no longer exploitable. Because CI has no API key or local
model, it uses the `rules` fixer. The test is about the harness and the fixes, not
about a model.

That makes it a real regression gate: change a fixer so it reintroduces an
exploitable path, and the matching grade stops being good, so CI goes red. Revert,
and it's green. [PR #1](https://github.com/rishi-sangare/codeant-fixbench/pull/1) is
a worked example, left open unmerged: a suppress-only V01 fix turns CI red
([run](https://github.com/rishi-sangare/codeant-fixbench/actions/runs/52154336521)),
the revert turns it green
([run](https://github.com/rishi-sangare/codeant-fixbench/actions/runs/52154420279)).
See [docs/failures/](docs/failures/) for the writeups.

## Honest limitations

- The scanner is a heuristic, pattern-based finding oracle standing in for CodeAnt's
  SAST. It can be fooled, which is the point; the exploit replay is the real oracle.
- One exploit string per vulnerability. A narrow patch that blocks only that string counts as blocked.
- The smoke test makes five basic checks, not normal use of every patched route. A patch that
  disables a feature could still pass.
- V16 counts as fixed for the 7B model although its patch introduced a path traversal.
- The target is a compact purpose-built app, not a full juice-shop. The loop is what
  generalizes.
- `local-llm` numbers depend on the model you point it at; the table says which.
- Built with Claude Code doing most of the typing.

## Licence

MIT. See [LICENSE](LICENSE).
