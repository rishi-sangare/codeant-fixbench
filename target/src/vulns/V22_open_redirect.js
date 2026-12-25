// FIXBENCH-VULN: V22 | category: open-redirect | cwe: CWE-601
const meta = {
  id: "V22", category: "open-redirect", cwe: "CWE-601", severity: "medium",
  title: "Open redirect", route: "GET /redirect",
  file: "target/src/vulns/V22_open_redirect.js",
};

function register(app, ctx) {
  app.get("/redirect", (req, res) => {
    const to = req.query.to || "/";
    // VULN: redirects to any attacker-supplied destination.
    res.redirect(to);
  });
}

module.exports = { meta, register };
