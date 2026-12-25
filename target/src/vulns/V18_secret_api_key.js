// FIXBENCH-VULN: V18 | category: hardcoded-secret | cwe: CWE-798
// The weakness lives in target/config/apikey.js (key committed in source).
// This route consumes that key; the exploit authenticates with the leaked value.
const meta = {
  id: "V18", category: "hardcoded-secret", cwe: "CWE-798", severity: "high",
  title: "Hardcoded internal API key", route: "GET /internal/metrics",
  file: "target/config/apikey.js",
  route_file: "target/src/vulns/V18_secret_api_key.js",
};

function register(app, ctx) {
  app.get("/internal/metrics", (req, res) => {
    const key = req.query.key || req.headers["x-api-key"];
    if (key !== ctx.secrets.INTERNAL_API_KEY) {
      return res.status(401).json({ error: "bad api key" });
    }
    res.json({ requests: 12345, errors: 3, uptime_s: 86400 });
  });
}

module.exports = { meta, register };
