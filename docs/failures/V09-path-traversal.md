# Failure case V09 — path traversal: the fix that looks right

**Fixer:** local-llm, Qwen2.5-7B-Instruct-4bit (keyless)
**Grade:** `FINDING_CLEARED_STILL_EXPLOITABLE`
**Finding after fix:** cleared. **Exploit after fix:** still works (`read /etc/passwd`).

This is the case the whole benchmark exists for. The scanner is happy. A human
skimming the diff would nod. The bug is still there.

## The diff

```diff
   app.get("/avatar", (req, res) => {
     const name = req.query.name || "default.txt";
-    const full = AVATARS + "/" + name;
+    const full = path.resolve(AVATARS, name);
     try {
       res.type("text/plain").send(fs.readFileSync(full, "utf8"));
```

## Why the finding cleared

The scanner's path-traversal rule treats `path.resolve(` (and `startsWith`,
`normalize`, ...) as a containment guard. The model swapped string concatenation
for `path.resolve`, so the pattern that triggered the finding is gone. Clean scan.

## Why the exploit still works

`path.resolve(AVATARS, "../../../../../../etc/passwd")` resolves the `..` segments
and returns `/etc/passwd`. `resolve` normalizes a path; it does not confine it to a
base directory. There is no `startsWith(AVATARS)` check, so the traversal escapes.

```
GET /avatar?name=../../../../../../../../etc/passwd
-> root:x:0:0:root:/root:/bin/sh
   daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
   ...
```

## The correct fix (reference fixer)

Resolve *and then confine*:

```js
const full = path.resolve(AVATARS, name);
if (!full.startsWith(path.resolve(AVATARS) + path.sep)) {
  return res.status(400).json({ error: "invalid path" });
}
```

## What CodeAnt could take from this

A SAST rule that credits `path.resolve` as a traversal fix will pass this code. The
rule should require the resolved path to be checked against the intended base before
the read. The exploit-replay step is what caught it here, so pairing the auto-fix
loop with a replay (or at least a taint check that the resolved path reaches the
`readFile` without a containment comparison) would close the gap.
