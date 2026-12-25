// FIXBENCH-VULN: V10 | category: ssrf | cwe: CWE-918
const meta = {
  id: "V10", category: "ssrf", cwe: "CWE-918", severity: "high",
  title: "SSRF in image proxy", route: "GET /fetch-image",
  file: "target/src/vulns/V10_ssrf_image_proxy.js",
};

function register(app, ctx) {
  app.get("/fetch-image", async (req, res) => {
    const url = req.query.url;
    if (!url) return res.status(400).json({ error: "url required" });
    // VULN: fetches any attacker-supplied URL (no scheme/host allowlist).
    try {
      const r = await fetch(url);
      const body = await r.text();
      res.json({ status: r.status, body: body.slice(0, 2000) });
    } catch (e) {
      res.status(502).json({ error: String(e.message) });
    }
  });
}

module.exports = { meta, register };
