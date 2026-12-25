// FIXBENCH-VULN: V28 | category: csrf | cwe: CWE-352
const { requireUser } = require("../../lib/auth");

const meta = {
  id: "V28", category: "csrf", cwe: "CWE-352", severity: "medium",
  title: "State-changing action over GET with no CSRF token", route: "GET /account/clear-reviews",
  file: "target/src/vulns/V28_csrf_get_state_change.js",
};

function register(app, ctx) {
  app.get("/account/clear-reviews", (req, res) => {
    const u = requireUser(req, res, ctx);
    if (!u) return;
    // VULN: destructive action exposed via GET with no anti-CSRF token.
    const handle = String(u.email).split("@")[0];
    ctx.db.run("DELETE FROM reviews WHERE author = ?", [handle]);
    res.json({ cleared: true, method: "GET", user: handle });
  });
}

module.exports = { meta, register };
