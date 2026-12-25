// FIXBENCH-VULN: V17 | category: hardcoded-secret | cwe: CWE-798
// The weakness lives in target/config/jwt.js (secret committed in source).
// This route consumes that secret; the exploit forges an admin token with the leaked value.
const meta = {
  id: "V17", category: "hardcoded-secret", cwe: "CWE-798", severity: "critical",
  title: "Hardcoded JWT secret enables admin forgery", route: "GET /admin/report",
  file: "target/config/jwt.js",
  route_file: "target/src/vulns/V17_secret_jwt_admin.js",
};

function register(app, ctx) {
  app.get("/admin/report", (req, res) => {
    const token = (req.headers.authorization || "").replace(/^Bearer /, "");
    let claims;
    try {
      claims = ctx.jwt.verifyInsecure(token, ctx.secrets.JWT_SECRET);
    } catch (e) {
      return res.status(401).json({ error: "invalid token" });
    }
    if (claims.role !== "admin") return res.status(403).json({ error: "forbidden" });
    res.json({ report: "revenue-2026", secret_metric: 42 });
  });
}

module.exports = { meta, register };
