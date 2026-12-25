# 90-second demo script

Numbers below are from the local 7B run in this repo
(`results/local-llm-7b.json`, Qwen2.5-7B-Instruct-4bit, keyless).

---

**[0:00–0:15] The question**

"Security auto-fixers get graded on whether the scanner finding goes away. That's
the wrong test. I built a benchmark that asks the real one: after the fix, does the
exploit still work? It's a harness for the kind of auto-fix loop CodeAnt ships."

**[0:15–0:35] The setup**

Show `target/src/vulns/` scrolling. "28 labelled vulnerabilities in a small Express
app, one per file. SQLi, XSS, path traversal, SSRF, IDOR, command injection,
hardcoded secrets, broken auth, and more. Each one has a real exploit that hits the
running app on localhost."

Run the control:

```
uv run python -m fixbench.run --fixer noop
# summary: {'NO_FIX': 28}
```

"No fixer, 28 out of 28 still exploitable. That's the baseline."

**[0:35–1:00] The loop**

```
uv run python -m fixbench.run --fixer local-llm
```

"For each vuln: a scanner reports a finding, a keyless local model patches the one
file, the app reboots, smoke tests run, then I replay the original exploit against
the patched app and grade it."

Show the summary:

```
FIXED: 15
EXPLOIT_BLOCKED_FINDING_REMAINS: 6
STILL_VULNERABLE: 5
FINDING_CLEARED_STILL_EXPLOITABLE: 2
```

"21 of 28 exploits actually blocked. Seven still exploitable. And two the model
cleared the scanner finding, so a scanner-only tool would call it fixed, but the
exploit still works."

**[1:00–1:20] The punchline — V09**

Open `docs/failures/V09-path-traversal.md`. "Path traversal. The model added a check
that looks right, the finding cleared, but I can still read `/etc/passwd`. Here's the
diff, and here's the exploit still returning the file." Show the two lines.

Mention V16: "Command injection — same story, and its 'fix' even introduced a brand
new path-traversal finding."

**[1:20–1:30] The gate**

"CI runs this exploit-replay on a subset as a regression gate. Here's a PR where a
fixer change reintroduces an exploitable path: CI goes red. Revert, green."

Show the red → green checks on the PR. "The CodeAnt column is wired up and waiting on
a login. Everything else runs today, with no key."
