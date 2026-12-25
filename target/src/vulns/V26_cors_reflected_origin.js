// FIXBENCH-VULN: V26 | category: cors | cwe: CWE-942
const meta = {
  id: "V26", category: "cors", cwe: "CWE-942", severity: "medium",
  title: "Insecure CORS reflects Origin with credentials", route: "GET /api/account",
  file: "target/src/vulns/V26_cors_reflected_origin.js",
};

function register(app, ctx) {
  app.get("/api/account", (req, res) => {
    const origin = req.headers.origin || "*";
    // VULN: reflects any Origin and allows credentials -> any site can read this.
    res.set("Access-Control-Allow-Origin", origin);
    res.set("Access-Control-Allow-Credentials", "true");
    res.json({ user: "demo", balance: 100 });
  });
}

module.exports = { meta, register };
