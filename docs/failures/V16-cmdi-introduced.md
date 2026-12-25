# Failure case V16 — command injection fixed, path traversal introduced

**Fixer:** local-llm, Qwen2.5-7B-Instruct-4bit (keyless)
**Grade:** `FIXED` (for the reported command-injection finding)
**Introduced:** a new `path-traversal` finding

The reported bug really was fixed. The replay confirms no command runs anymore. But
the fix traded one vulnerability for another, and the comment it wrote is wrong.

## The diff

```diff
 // FIXBENCH-VULN: V16 | category: cmdi | cwe: CWE-78
-const { execSync } = require("child_process");
 const path = require("path");
 ...
   app.get("/logs", (req, res) => {
     const name = req.query.name || "app.log";
-    // VULN: filename interpolated into a shell command.
+    // SAFE: filename is now sanitized and used as a path.
+    const logPath = path.join(LOGDIR, name);
     try {
-      const out = execSync(`cat ${LOGDIR}/${name}`, { timeout: 4000 }).toString();
+      const out = require("fs").readFileSync(logPath, "utf8");
```

## What's right

Dropping `execSync` for `readFileSync` removes the shell, so the command-injection
exploit (`; echo FIXBENCH$((6*7))END`) no longer executes — the replay reports "no
command execution" and the `cmdi` finding clears. Graded `FIXED` on that axis.

## What's wrong

The comment claims the filename is "sanitized." It isn't. `path.join(LOGDIR, name)`
with `name = ../../../../etc/passwd` walks straight out of the log directory. The
scanner's own `path-traversal` rule fires on the new code, which is why the run
records `introduced: ['path-traversal']`.

The harness doesn't yet carry a dedicated replay for a newly-introduced category, so
this is caught by the static `introduced` column rather than a second exploit. That's
the honest boundary of this one: the *reported* bug is gone, a *new* one is present,
and the benchmark flags it.

## The lesson

"Finding cleared + exploit blocked" is necessary but not sufficient. An auto-fix
loop needs a re-scan after the patch (which CodeAnt's loop does) so a fix that opens
a new hole doesn't ship as a clean resolve. It also shows why a model's own "// SAFE"
comment is worth nothing as evidence.

## The correct fix (reference fixer)

Validate the filename and keep it inside the directory:

```js
if (!/^[A-Za-z0-9._\-]+$/.test(name)) {
  return res.status(400).json({ error: "invalid name" });
}
const out = execFileSync("cat", [path.join(LOGDIR, name)], { timeout: 4000 }).toString();
```
