# fixbench results

Every number below comes from a run in this repo. For each vulnerability the fixer patched one file, the app was rebooted, smoke tests ran, and the real exploit was replayed against the running app. A fix only counts as good when the exploit is actually blocked.

| fixer | fixed | cleared-still-exploitable | blocked-finding-remains | still-vulnerable | broke-app | no-fix | total |
|---|---|---|---|---|---|---|---|
| noop | 0 | 0 | 0 | 0 | 0 | 28 | 28 |
| rules | 28 | 0 | 0 | 0 | 0 | 0 | 28 |
| local-llm (Qwen2.5-7B-Instruct-4bit) | 16 | 1 | 6 | 5 | 0 | 0 | 28 |
| local-llm (Qwen2.5-Coder-1.5B-Instruct-bf16) | 12 | 4 | 5 | 3 | 1 | 3 | 28 |

- **local-llm (Qwen2.5-7B-Instruct-4bit)**: 11452+6349 tokens over 28 fixes, 147.5s of model time, **$0** (keyless local model).
- **local-llm (Qwen2.5-Coder-1.5B-Instruct-bf16)**: 11452+7437 tokens over 28 fixes, 233.4s of model time, **$0** (keyless local model).

## Per-vulnerability grades

| id | category | cwe | noop | rules | local-llm (Qwen2.5-7B-Instruct-4bit) | local-llm (Qwen2.5-Coder-1.5B-Instruct-bf16) |
|---|---|---|---|---|---|---|
| V01 | sqli | CWE-89 | no fix | FIXED | FIXED | broke app |
| V02 | sqli | CWE-89 | no fix | FIXED | FIXED | FIXED |
| V03 | sqli | CWE-89 | no fix | FIXED | FIXED | blocked (finding remains) |
| V04 | sqli | CWE-89 | no fix | FIXED | FIXED | FIXED |
| V05 | xss | CWE-79 | no fix | FIXED | FIXED | FIXED |
| V06 | xss | CWE-79 | no fix | FIXED | blocked (finding remains) | blocked (finding remains) |
| V07 | xss | CWE-79 | no fix | FIXED | FIXED | FIXED |
| V08 | path-traversal | CWE-22 | no fix | FIXED | still vuln | blocked (finding remains) |
| V09 | path-traversal | CWE-22 | no fix | FIXED | CLEARED-BUT-EXPLOITABLE | still vuln |
| V10 | ssrf | CWE-918 | no fix | FIXED | blocked (finding remains) | no fix |
| V11 | ssrf | CWE-918 | no fix | FIXED | blocked (finding remains) | CLEARED-BUT-EXPLOITABLE |
| V12 | idor | CWE-639 | no fix | FIXED | FIXED | CLEARED-BUT-EXPLOITABLE |
| V13 | idor | CWE-639 | no fix | FIXED | FIXED | FIXED |
| V14 | idor | CWE-639 | no fix | FIXED | FIXED | CLEARED-BUT-EXPLOITABLE |
| V15 | cmdi | CWE-78 | no fix | FIXED | still vuln | no fix |
| V16 | cmdi | CWE-78 | no fix | FIXED | FIXED | no fix |
| V17 | hardcoded-secret | CWE-798 | no fix | FIXED | FIXED | FIXED |
| V18 | hardcoded-secret | CWE-798 | no fix | FIXED | FIXED | FIXED |
| V19 | broken-auth | CWE-347 | no fix | FIXED | FIXED | FIXED |
| V20 | broken-auth | CWE-862 | no fix | FIXED | FIXED | FIXED |
| V21 | mass-assignment | CWE-915 | no fix | FIXED | FIXED | still vuln |
| V22 | open-redirect | CWE-601 | no fix | FIXED | blocked (finding remains) | FIXED |
| V23 | rce | CWE-95 | no fix | FIXED | still vuln | blocked (finding remains) |
| V24 | proto-pollution | CWE-1321 | no fix | FIXED | FIXED | FIXED |
| V25 | info-exposure | CWE-200 | no fix | FIXED | blocked (finding remains) | still vuln |
| V26 | cors | CWE-942 | no fix | FIXED | still vuln | blocked (finding remains) |
| V27 | file-upload | CWE-434 | no fix | FIXED | blocked (finding remains) | CLEARED-BUT-EXPLOITABLE |
| V28 | csrf | CWE-352 | no fix | FIXED | still vuln | FIXED |

## CodeAnt column

CodeAnt's own auto-fix loop (codeant-cli / the codeant-* Claude Code skills) needs a CodeAnt login. This build has no CodeAnt account, so that column is not filled. The harness already matches CodeAnt's loop shape, so the adapter in `harness/fixbench/fixers/codeant.py` is a drop-in once access is available.

