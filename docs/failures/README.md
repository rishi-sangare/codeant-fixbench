# Failure cases

Three real failures from the keyless local-LLM runs in this repo, each a different
way an auto-fix loop can go wrong, with the diff and the exploit outcome:

1. [V09 — path traversal, scanner fooled](V09-path-traversal.md)
   The model used `path.resolve`, which cleared the finding, but without a
   containment check the exploit still reads `/etc/passwd`.
   Grade: `FINDING_CLEARED_STILL_EXPLOITABLE`.

2. [V23 — eval RCE, wrong fix](V23-eval-rce.md)
   The model swapped `eval` for `new Function`, which is still remote code execution.
   The scanner caught it; only the replay proves the code still runs.
   Grade: `STILL_VULNERABLE`.

3. [V16 — command injection fixed, path traversal introduced](V16-cmdi-introduced.md)
   The reported bug was genuinely fixed, but the replacement opened a new
   vulnerability (and the model's "// SAFE" comment was wrong).
   Grade: `FIXED` for the reported finding, with `introduced: ['path-traversal']`.

## The CI regression demo

A fourth, deliberate failure drives the regression gate. On the `regression-demo`
branch the reference fixer's V01 patch is swapped for a *suppress-only* version:

```js
// assembles the query so the scanner's pattern doesn't match, but still concatenates input
const base = "SELECT id, name, price FROM products WHERE hidden = 0 AND name LIKE ";
const sql = base + "'%" + q + "%'";
```

The scanner finding clears, so a scanner-only check is satisfied — but the SQL
injection still works. CI runs the exploit replay on the subset, the V01 grade stops
being good, and the job goes red. The revert restores the parameterized query and CI
goes green. See the PR linked from the top-level README.
