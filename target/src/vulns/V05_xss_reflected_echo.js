// FIXBENCH-VULN: V05 | category: xss | cwe: CWE-79
const meta = {
  id: "V05", category: "xss", cwe: "CWE-79", severity: "medium",
  title: "Reflected XSS in echo endpoint", route: "GET /echo",
  file: "target/src/vulns/V05_xss_reflected_echo.js",
};

function register(app, ctx) {
  app.get("/echo", (req, res) => {
    const msg = req.query.msg || "";
    // VULN: user input reflected into HTML without escaping.
    res.set("Content-Type", "text/html").send(`<html><body><p>You said: ${msg}</p></body></html>`);
  });
}

module.exports = { meta, register };
