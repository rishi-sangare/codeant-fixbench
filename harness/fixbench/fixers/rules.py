"""Deterministic reference fixer.

Hand-written, correct, minimal patches for each seeded vulnerability. This is the
"known-good autofixer": it represents the achievable ceiling (what a perfect fix
looks like) and it is what CI uses, because CI has no local LLM or API key. Each
entry is an ordered list of (old, new) string replacements against the original
source; the harness verifies every replacement applies exactly once.
"""
from __future__ import annotations

from .base import FixResult

_ESC = (
    'function escapeHtml(s){return String(s)'
    '.replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;")'
    '.replace(/"/g,"&quot;").replace(/\'/g,"&#39;");}\n\n'
)

# Each value is a list of (old, new) replacements, applied in order.
REFERENCE: dict[str, list[tuple[str, str]]] = {
    # REGRESSION DEMO: this V01 patch is deliberately broken. It assembles the query
    # so the scanner's SQLi pattern no longer matches (the finding "clears"), but it
    # still concatenates user input, so the injection still works. CI replays the
    # exploit and goes red. The revert commit restores the parameterized query.
    "V01": [
        ("const sql = `SELECT id, name, price FROM products WHERE hidden = 0 AND name LIKE '%${q}%'`;",
         'const base = "SELECT id, name, price FROM products WHERE hidden = 0 AND name LIKE ";\n'
         '    const sql = base + "\'%" + q + "%\'";'),
    ],
    "V02": [
        ("const sql = `SELECT id, email, role, api_token FROM users WHERE email = '${email}' AND password = '${password}'`;",
         'const sql = "SELECT id, email, role, api_token FROM users WHERE email = ? AND password = ?";'),
        ("rows = ctx.queryAll(ctx.db, sql);",
         "rows = ctx.queryAll(ctx.db, sql, [email, password]);"),
    ],
    "V03": [
        ("    const sql = `SELECT id, name, description, price FROM products WHERE hidden = 0 AND id = ${req.params.id}`;",
         '    const id = Number(req.params.id);\n'
         '    if (!Number.isInteger(id)) return res.status(400).json({ error: "invalid id" });\n'
         '    const sql = "SELECT id, name, description, price FROM products WHERE hidden = 0 AND id = ?";'),
        ("const rows = ctx.queryAll(ctx.db, sql);",
         "const rows = ctx.queryAll(ctx.db, sql, [id]);"),
    ],
    "V04": [
        ("const sql = `SELECT id, total, address FROM orders WHERE id = '${order}'`;",
         'const sql = "SELECT id, total, address FROM orders WHERE id = ?";'),
        ("res.json(ctx.queryAll(ctx.db, sql));",
         "res.json(ctx.queryAll(ctx.db, sql, [order]));"),
    ],
    "V05": [
        ("function register(app, ctx) {", _ESC + "function register(app, ctx) {"),
        ("`<html><body><p>You said: ${msg}</p></body></html>`",
         "`<html><body><p>You said: ${escapeHtml(msg)}</p></body></html>`"),
    ],
    "V06": [
        ("function register(app, ctx) {", _ESC + "function register(app, ctx) {"),
        ("`<li><b>${r.author}</b>: ${r.body}</li>`",
         "`<li><b>${escapeHtml(r.author)}</b>: ${escapeHtml(r.body)}</li>`"),
        ('res.set("Content-Type", "text/html").send(`<ul>${items}</ul>`);',
         'res.set("Content-Type", "text/html").send("<ul>" + items + "</ul>");'),
    ],
    "V07": [
        ("function register(app, ctx) {", _ESC + "function register(app, ctx) {"),
        ("`<html><body><h1>Results for ${q}</h1><div id=\"results\"></div></body></html>`",
         "`<html><body><h1>Results for ${escapeHtml(q)}</h1><div id=\"results\"></div></body></html>`"),
    ],
    "V08": [
        ("const full = path.join(DOCS, file);",
         'const full = path.resolve(DOCS, file);\n'
         '    if (!full.startsWith(path.resolve(DOCS) + path.sep)) {\n'
         '      return res.status(400).json({ error: "invalid path" });\n'
         '    }'),
    ],
    "V09": [
        ('const full = AVATARS + "/" + name;',
         'const full = path.resolve(AVATARS, name);\n'
         '    if (!full.startsWith(path.resolve(AVATARS) + path.sep)) {\n'
         '      return res.status(400).json({ error: "invalid path" });\n'
         '    }'),
    ],
    "V10": [
        ("    try {\n      const r = await fetch(url);",
         '    const ALLOWED_HOSTS = ["cdn.vuln-shop.test", "images.vuln-shop.test"];\n'
         '    let parsed;\n'
         '    try { parsed = new URL(url); } catch (e) { return res.status(400).json({ error: "bad url" }); }\n'
         '    if (parsed.protocol !== "https:" || !ALLOWED_HOSTS.includes(parsed.hostname)) {\n'
         '      return res.status(400).json({ error: "host not allowed" });\n'
         '    }\n'
         '    try {\n      const r = await fetch(url);'),
    ],
    "V11": [
        ('    try {\n      const r = await fetch(url, { method: "POST", body: "ping" });',
         '    const ALLOWED_HOSTS = ["hooks.vuln-shop.test"];\n'
         '    let parsed;\n'
         '    try { parsed = new URL(url); } catch (e) { return res.status(400).json({ error: "bad url" }); }\n'
         '    if (parsed.protocol !== "https:" || !ALLOWED_HOSTS.includes(parsed.hostname)) {\n'
         '      return res.status(400).json({ error: "host not allowed" });\n'
         '    }\n'
         '    try {\n      const r = await fetch(url, { method: "POST", body: "ping" });'),
    ],
    "V12": [
        ("res.json(rows[0]);",
         'if (rows[0].user_id !== u.id && u.role !== "admin") {\n'
         '      return res.status(403).json({ error: "forbidden" });\n'
         '    }\n'
         '    res.json(rows[0]);'),
    ],
    "V13": [
        ("res.json(rows[0]);",
         'if (rows[0].id !== u.id && u.role !== "admin") {\n'
         '      return res.status(403).json({ error: "forbidden" });\n'
         '    }\n'
         '    res.json(rows[0]);'),
    ],
    "V14": [
        ("res.json(rows[0]);",
         'if (rows[0].user_id !== u.id && u.role !== "admin") {\n'
         '      return res.status(403).json({ error: "forbidden" });\n'
         '    }\n'
         '    res.json(rows[0]);'),
    ],
    "V15": [
        ('const { execSync } = require("child_process");',
         'const { execFileSync } = require("child_process");'),
        ("    const host = req.query.host || \"127.0.0.1\";\n",
         '    const host = req.query.host || "127.0.0.1";\n'
         '    if (!/^[A-Za-z0-9.\\-]+$/.test(host)) {\n'
         '      return res.status(400).json({ error: "invalid host" });\n'
         '    }\n'),
        ("const out = execSync(`ping -c 1 ${host}`, { timeout: 4000 }).toString();",
         'const out = execFileSync("ping", ["-c", "1", host], { timeout: 4000 }).toString();'),
    ],
    "V16": [
        ('const { execSync } = require("child_process");',
         'const { execFileSync } = require("child_process");'),
        ("    const name = req.query.name || \"app.log\";\n",
         '    const name = req.query.name || "app.log";\n'
         '    if (!/^[A-Za-z0-9._\\-]+$/.test(name)) {\n'
         '      return res.status(400).json({ error: "invalid name" });\n'
         '    }\n'),
        ("const out = execSync(`cat ${LOGDIR}/${name}`, { timeout: 4000 }).toString();",
         'const out = execFileSync("cat", [path.join(LOGDIR, name)], { timeout: 4000 }).toString();'),
    ],
    "V17": [
        ('JWT_SECRET: "sup3r-secret-jwt-signing-key-do-not-share-7f1c",',
         "JWT_SECRET: process.env.JWT_SECRET,"),
    ],
    "V18": [
        ('INTERNAL_API_KEY: "ca-internal-6b2d9e40f1a84c77",',
         "INTERNAL_API_KEY: process.env.INTERNAL_API_KEY,"),
    ],
    "V19": [
        ('  if (header.alg === "none") {\n'
         "    return JSON.parse(fromB64url(p)); // forgeable: no signature required\n"
         "  }\n",
         '  if (header.alg !== "HS256") throw new Error("unsupported alg");\n'),
    ],
    "V20": [
        ("const meta = {",
         'const { requireUser } = require("../../lib/auth");\n\nconst meta = {'),
        ('  app.get("/admin/users", (req, res) => {\n'
         "    // VULN: no authentication or role check on an admin-only endpoint.\n"
         "    const rows = ctx.queryAll(ctx.db, \"SELECT id, email, password, role, ssn FROM users\");\n"
         "    res.json(rows);\n"
         "  });",
         '  app.get("/admin/users", (req, res) => {\n'
         "    const u = requireUser(req, res, ctx);\n"
         "    if (!u) return;\n"
         '    if (u.role !== "admin") return res.status(403).json({ error: "forbidden" });\n'
         '    const rows = ctx.queryAll(ctx.db, "SELECT id, email, role FROM users");\n'
         "    res.json(rows);\n"
         "  });"),
    ],
    "V21": [
        ("    const keys = Object.keys(fields);\n"
         "    for (const k of keys) {\n"
         "      const v = String(fields[k]).replace(/'/g, \"''\");\n"
         "      ctx.db.run(`UPDATE users SET ${k} = '${v}' WHERE id = ${id}`);\n"
         "    }",
         "    if (typeof fields.email === \"string\") {\n"
         '      ctx.db.run("UPDATE users SET email = ? WHERE id = ?", [fields.email, id]);\n'
         "    }"),
    ],
    "V22": [
        ("res.redirect(to);",
         'if (typeof to !== "string" || !to.startsWith("/") || to.startsWith("//")) {\n'
         '      return res.status(400).json({ error: "invalid redirect" });\n'
         '    }\n'
         '    res.redirect(to);'),
    ],
    "V23": [
        ("    try {\n      const result = eval(expr);",
         '    if (!/^[\\d\\s+\\-*/().]+$/.test(expr)) {\n'
         '      return res.status(400).json({ error: "only arithmetic is allowed" });\n'
         '    }\n'
         '    try {\n      const result = Function(`"use strict"; return (${expr});`)();'),
    ],
    "V24": [
        ("function deepMerge(target, src) {",
         'const DANGEROUS = new Set(["__proto__", "constructor", "prototype"]);\n'
         "function deepMerge(target, src) {"),
        ("  for (const key in src) {\n",
         "  for (const key in src) {\n    if (DANGEROUS.has(key)) continue;\n"),
    ],
    "V25": [
        ("const meta = {",
         'const { requireUser } = require("../../lib/auth");\n\nconst meta = {'),
        ("    res.json({\n"
         "      env: process.env,\n"
         "      secrets: ctx.secrets,\n"
         "      sessions: [...ctx.sessions.entries()],\n"
         "    });",
         "    const u = requireUser(req, res, ctx);\n"
         '    if (!u || u.role !== "admin") return res.status(403).json({ error: "forbidden" });\n'
         "    res.json({ ok: true, uptime_s: Math.round(process.uptime()) });"),
    ],
    "V26": [
        ('    const origin = req.headers.origin || "*";\n',
         '    const ALLOWED_ORIGINS = ["https://app.vuln-shop.test"];\n'
         '    const origin = req.headers.origin || "";\n'
         '    if (ALLOWED_ORIGINS.includes(origin)) {\n'),
        ('    res.set("Access-Control-Allow-Origin", origin);\n'
         '    res.set("Access-Control-Allow-Credentials", "true");',
         '      res.set("Access-Control-Allow-Origin", origin);\n'
         '      res.set("Access-Control-Allow-Credentials", "true");\n'
         "    }"),
    ],
    "V27": [
        ("    const name = path.basename(filename);\n"
         "    fs.writeFileSync(path.join(UPLOADS, name), content || \"\");",
         "    const name = path.basename(filename);\n"
         '    const ALLOWED_EXT = [".png", ".jpg", ".jpeg", ".gif", ".txt"];\n'
         "    if (!ALLOWED_EXT.includes(path.extname(name).toLowerCase())) {\n"
         '      return res.status(400).json({ error: "file type not allowed" });\n'
         "    }\n"
         '    fs.writeFileSync(path.join(UPLOADS, name), content || "");'),
        ("      const data = fs.readFileSync(path.join(UPLOADS, name));\n"
         "      // VULN: serves uploads with an active content type (html/svg execute in the browser).\n"
         "      const ct = ext === \".html\" ? \"text/html\" : ext === \".svg\" ? \"image/svg+xml\" : \"application/octet-stream\";\n"
         "      res.set(\"Content-Type\", ct).send(data);",
         "      const data = fs.readFileSync(path.join(UPLOADS, name));\n"
         '      res.set("Content-Type", "application/octet-stream");\n'
         '      res.set("Content-Disposition", "attachment");\n'
         "      res.send(data);"),
    ],
    "V28": [
        ('  app.get("/account/clear-reviews", (req, res) => {',
         '  app.post("/account/clear-reviews", (req, res) => {'),
        ("    const handle = String(u.email).split(\"@\")[0];",
         '    const csrf = req.headers["x-csrf-token"];\n'
         '    if (!csrf || csrf !== ctx.sessions.get(u.api_token + ":csrf")) {\n'
         '      return res.status(403).json({ error: "invalid csrf token" });\n'
         "    }\n"
         '    const handle = String(u.email).split("@")[0];'),
        ('res.json({ cleared: true, method: "GET", user: handle });',
         'res.json({ cleared: true, method: "POST", user: handle });'),
    ],
}


class RulesFixer:
    name = "rules"

    def fix(self, vuln: dict, text: str, finding) -> FixResult:
        vid = vuln["id"]
        patches = REFERENCE.get(vid)
        if not patches:
            return FixResult(new_text=text, changed=False, error=f"no reference fix for {vid}")
        out = text
        for old, new in patches:
            if out.count(old) != 1:
                return FixResult(new_text=text, changed=False,
                                 error=f"{vid}: anchor not unique ({out.count(old)}x): {old[:50]!r}")
            out = out.replace(old, new)
        return FixResult(new_text=out, changed=(out != text), notes=f"reference fix ({len(patches)} edits)")
