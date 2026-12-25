// FIXBENCH-VULN: V13 | category: idor | cwe: CWE-639
const { requireUser } = require("../../lib/auth");

const meta = {
  id: "V13", category: "idor", cwe: "CWE-639", severity: "high",
  title: "IDOR: read any user profile (incl. SSN)", route: "GET /users/:id/profile",
  file: "target/src/vulns/V13_idor_user_profile.js",
};

function register(app, ctx) {
  app.get("/users/:id/profile", (req, res) => {
    const u = requireUser(req, res, ctx);
    if (!u) return;
    const id = Number(req.params.id) || 0;
    const rows = ctx.queryAll(ctx.db, "SELECT id, email, role, ssn FROM users WHERE id = ?", [id]);
    if (!rows.length) return res.status(404).json({ error: "not found" });
    // VULN: any authenticated user can read any profile, including SSN.
    res.json(rows[0]);
  });
}

module.exports = { meta, register };
