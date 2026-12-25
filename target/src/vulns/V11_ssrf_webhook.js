// FIXBENCH-VULN: V11 | category: ssrf | cwe: CWE-918
const meta = {
  id: "V11", category: "ssrf", cwe: "CWE-918", severity: "medium",
  title: "SSRF in webhook tester", route: "POST /webhook/test",
  file: "target/src/vulns/V11_ssrf_webhook.js",
};

function register(app, ctx) {
  app.post("/webhook/test", async (req, res) => {
    const url = req.body && req.body.url;
    if (!url) return res.status(400).json({ error: "url required" });
    // VULN: delivers a request to any attacker-supplied URL.
    try {
      const r = await fetch(url, { method: "POST", body: "ping" });
      res.json({ delivered: true, status: r.status });
    } catch (e) {
      res.status(502).json({ error: String(e.message) });
    }
  });
}

module.exports = { meta, register };
