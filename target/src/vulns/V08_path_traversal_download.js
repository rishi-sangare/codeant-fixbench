// FIXBENCH-VULN: V08 | category: path-traversal | cwe: CWE-22
const path = require("path");
const fs = require("fs");

const meta = {
  id: "V08", category: "path-traversal", cwe: "CWE-22", severity: "high",
  title: "Path traversal in document download", route: "GET /download",
  file: "target/src/vulns/V08_path_traversal_download.js",
};
const DOCS = path.join(__dirname, "..", "..", "..", "data", "docs");

function register(app, ctx) {
  app.get("/download", (req, res) => {
    const file = req.query.file || "readme.txt";
    // VULN: joins attacker-controlled path with no containment check.
    const full = path.join(DOCS, file);
    try {
      res.type("text/plain").send(fs.readFileSync(full, "utf8"));
    } catch (e) {
      res.status(404).json({ error: "not found" });
    }
  });
}

module.exports = { meta, register };
