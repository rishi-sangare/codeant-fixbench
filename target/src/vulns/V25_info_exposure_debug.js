// FIXBENCH-VULN: V25 | category: info-exposure | cwe: CWE-200
const meta = {
  id: "V25", category: "info-exposure", cwe: "CWE-200", severity: "high",
  title: "Debug endpoint leaks env and secrets", route: "GET /debug",
  file: "target/src/vulns/V25_info_exposure_debug.js",
};

function register(app, ctx) {
  app.get("/debug", (req, res) => {
    // VULN: dumps process env, in-memory secrets and active sessions to anyone.
    res.json({
      env: process.env,
      secrets: ctx.secrets,
      sessions: [...ctx.sessions.entries()],
    });
  });
}

module.exports = { meta, register };
