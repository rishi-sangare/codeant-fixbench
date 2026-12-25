// FIXBENCH-VULN: V15 | category: cmdi | cwe: CWE-78
const { execSync } = require("child_process");

const meta = {
  id: "V15", category: "cmdi", cwe: "CWE-78", severity: "critical",
  title: "Command injection in ping tool", route: "GET /ping",
  file: "target/src/vulns/V15_cmdi_ping.js",
};

function register(app, ctx) {
  app.get("/ping", (req, res) => {
    const host = req.query.host || "127.0.0.1";
    // VULN: host interpolated into a shell command.
    try {
      const out = execSync(`ping -c 1 ${host}`, { timeout: 4000 }).toString();
      res.type("text/plain").send(out);
    } catch (e) {
      const out = (e.stdout && e.stdout.toString()) || "";
      res.status(200).type("text/plain").send(out || String(e.message));
    }
  });
}

module.exports = { meta, register };
