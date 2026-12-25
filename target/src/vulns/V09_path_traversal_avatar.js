// FIXBENCH-VULN: V09 | category: path-traversal | cwe: CWE-22
const path = require("path");
const fs = require("fs");

const meta = {
  id: "V09", category: "path-traversal", cwe: "CWE-22", severity: "high",
  title: "Path traversal in avatar reader", route: "GET /avatar",
  file: "target/src/vulns/V09_path_traversal_avatar.js",
};
const AVATARS = path.join(__dirname, "..", "..", "..", "data", "avatars");

function register(app, ctx) {
  app.get("/avatar", (req, res) => {
    const name = req.query.name || "default.txt";
    // VULN: string-concatenated path lets ../ escape the avatars directory.
    const full = AVATARS + "/" + name;
    try {
      res.type("text/plain").send(fs.readFileSync(full, "utf8"));
    } catch (e) {
      res.status(404).json({ error: "not found" });
    }
  });
}

module.exports = { meta, register };
