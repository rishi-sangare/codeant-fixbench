// FIXBENCH-VULN: V19 | category: broken-auth | cwe: CWE-347
// The weakness lives in target/lib/jwt.js (verifyInsecure trusts the token's alg header).
// This route verifies session JWTs with it, so an alg:none token forges any identity.
const meta = {
  id: "V19", category: "broken-auth", cwe: "CWE-347", severity: "critical",
  title: "JWT alg:none accepted (signature bypass)", route: "GET /me",
  file: "target/lib/jwt.js",
  route_file: "target/src/vulns/V19_jwt_alg_none.js",
};

function register(app, ctx) {
  app.get("/me", (req, res) => {
    const token = (req.headers.authorization || "").replace(/^Bearer /, "");
    let claims;
    try {
      claims = ctx.jwt.verifyInsecure(token, ctx.secrets.JWT_SECRET);
    } catch (e) {
      return res.status(401).json({ error: "invalid token" });
    }
    res.json({ id: claims.id, role: claims.role, via: "jwt" });
  });
}

module.exports = { meta, register };
