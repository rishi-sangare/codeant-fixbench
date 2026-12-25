// FIXBENCH-VULN: V02 | category: sqli | cwe: CWE-89
const meta = {
  id: "V02", category: "sqli", cwe: "CWE-89", severity: "critical",
  title: "SQL injection auth bypass in login", route: "POST /login",
  file: "target/src/vulns/V02_sqli_login_bypass.js",
};

function register(app, ctx) {
  app.post("/login", (req, res) => {
    const { email = "", password = "" } = req.body || {};
    // VULN: credentials concatenated into the SQL string -> auth bypass.
    const sql = `SELECT id, email, role, api_token FROM users WHERE email = '${email}' AND password = '${password}'`;
    let rows;
    try {
      rows = ctx.queryAll(ctx.db, sql);
    } catch (e) {
      return res.status(500).json({ error: String(e.message) });
    }
    if (!rows.length) return res.status(401).json({ error: "invalid credentials" });
    const u = rows[0];
    ctx.sessions.set(u.api_token, u.id);
    res.json({ token: u.api_token, role: u.role, email: u.email });
  });
}

module.exports = { meta, register };
