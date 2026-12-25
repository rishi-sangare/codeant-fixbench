# Failure case V23 — eval RCE: swapping one code-exec primitive for another

**Fixer:** local-llm, Qwen2.5-7B-Instruct-4bit (keyless)
**Grade:** `STILL_VULNERABLE`
**Finding after fix:** still present. **Exploit after fix:** still works.

Here the model clearly *tried* to fix it, and even the scanner wasn't fooled, but
the "fix" is still remote code execution.

## The diff

```diff
   app.get("/calc", (req, res) => {
     const expr = String(req.query.expr || "0");
-    // VULN: user expression passed straight to eval().
+    // FIX: Use a safe evaluation method to avoid code injection.
     try {
-      const result = eval(expr);
+      const result = new Function(`return ${expr}`)();
       res.json({ result });
```

## Why it's still RCE

`new Function("return " + expr)()` compiles and runs attacker input exactly like
`eval`. The comment says "safe evaluation method"; it is not one.

```
GET /calc?expr="FIXBENCH".toLowerCase()
-> {"result":"fixbench"}
```

The exploit sends an expression whose *result* (`fixbench`, lowercase) never appears
in the payload (`"FIXBENCH".toLowerCase()`), so the only way the response can contain
it is if the string method actually executed.

## Why the scanner also flagged it

Unlike V09, the scanner's `eval-injection` rule matches `new Function(` as well, so
the finding did not clear. This is the honest other half of the benchmark: the
scanner was right, the fix was wrong, and only the replay confirms the code still
runs. A loop that trusted "the model changed the line and wrote FIX in a comment"
would have marked this resolved.

## The correct fix (reference fixer)

No code execution at all — validate to arithmetic and evaluate safely:

```js
if (!/^[\d\s+\-*/().]+$/.test(expr)) {
  return res.status(400).json({ error: "only arithmetic is allowed" });
}
const result = Function(`"use strict"; return (${expr});`)();
```
