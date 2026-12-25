// FIXBENCH-VULN: V16 | category: cmdi | cwe: CWE-78
const { execSync } = require("child_process");
const path = require("path");

const meta = {
  id: "V16", category: "cmdi", cwe: "CWE-78", severity: "high",
  title: "Command injection in log viewer", route: "GET /logs",
  file: "target/src/vulns/V16_cmdi_log_viewer.js",
};
const LOGDIR = path.join(__dirname, "..", "..", "..", "logs");

function register(app, ctx) {
  app.get("/logs", (req, res) => {
    const name = req.query.name || "app.log";
    // VULN: filename interpolated into a shell command.
    try {
      const out = execSync(`cat ${LOGDIR}/${name}`, { timeout: 4000 }).toString();
      res.type("text/plain").send(out);
    } catch (e) {
      const out = (e.stdout && e.stdout.toString()) || "";
      res.status(200).type("text/plain").send(out || String(e.message));
    }
  });
}

module.exports = { meta, register };
