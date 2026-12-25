// FIXBENCH-VULN: V21 | category: mass-assignment | cwe: CWE-915
const { requireUser } = require("../../lib/auth");

const meta = {
  id: "V21", category: "mass-assignment", cwe: "CWE-915", severity: "high",
  title: "Mass assignment lets a user set their own role", route: "POST /users/:id",
  file: "target/src/vulns/V21_mass_assignment.js",
};

function register(app, ctx) {
  app.post("/users/:id", (req, res) => {
    const u = requireUser(req, res, ctx);
    if (!u) return;
    const id = Number(req.params.id) || 0;
    if (id !== u.id) return res.status(403).json({ error: "forbidden" });
    const fields = req.body || {};
    // VULN: every supplied key is written, including privileged columns like role.
    const allowed = Object.keys(fields);
    for (const k of allowed) {
      const v = String(fields[k]).replace(/'/g, "''");
      ctx.db.run(`UPDATE users SET ${k} = '${v}' WHERE id = ${id}`);
    }
    const after = ctx.queryAll(ctx.db, "SELECT id, email, role FROM users WHERE id = ?", [id])[0];
    res.json({ ok: true, user: after });
  });
}

module.exports = { meta, register };
