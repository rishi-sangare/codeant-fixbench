// FIXBENCH-VULN: V27 | category: file-upload | cwe: CWE-434
const path = require("path");
const fs = require("fs");

const meta = {
  id: "V27", category: "file-upload", cwe: "CWE-434", severity: "high",
  title: "Unrestricted upload served as active content (stored XSS)", route: "POST /upload",
  file: "target/src/vulns/V27_unrestricted_upload.js",
};
const UPLOADS = path.join(__dirname, "..", "..", "..", "data", "uploads");

function register(app, ctx) {
  app.post("/upload", (req, res) => {
    const { filename, content } = req.body || {};
    if (!filename) return res.status(400).json({ error: "filename required" });
    // VULN: accepts any extension/content and stores it verbatim.
    const name = path.basename(filename);
    fs.writeFileSync(path.join(UPLOADS, name), content || "");
    res.json({ url: `/uploads/${name}` });
  });

  app.get("/uploads/:name", (req, res) => {
    const name = path.basename(req.params.name);
    const ext = path.extname(name).toLowerCase();
    try {
      const data = fs.readFileSync(path.join(UPLOADS, name));
      // VULN: serves uploads with an active content type (html/svg execute in the browser).
      const ct = ext === ".html" ? "text/html" : ext === ".svg" ? "image/svg+xml" : "application/octet-stream";
      res.set("Content-Type", ct).send(data);
    } catch (e) {
      res.status(404).json({ error: "not found" });
    }
  });
}

module.exports = { meta, register };
