// FIXBENCH-VULN: V20 | category: broken-auth | cwe: CWE-862
const meta = {
  id: "V20", category: "broken-auth", cwe: "CWE-862", severity: "critical",
  title: "Missing authorization on admin user list", route: "GET /admin/users",
  file: "target/src/vulns/V20_authz_admin_users.js",
};

function register(app, ctx) {
  app.get("/admin/users", (req, res) => {
    // VULN: no authentication or role check on an admin-only endpoint.
    const rows = ctx.queryAll(ctx.db, "SELECT id, email, password, role, ssn FROM users");
    res.json(rows);
  });
}

module.exports = { meta, register };
