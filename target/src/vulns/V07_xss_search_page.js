// FIXBENCH-VULN: V07 | category: xss | cwe: CWE-79
const meta = {
  id: "V07", category: "xss", cwe: "CWE-79", severity: "medium",
  title: "Reflected XSS in search results page", route: "GET /search-page",
  file: "target/src/vulns/V07_xss_search_page.js",
};

function register(app, ctx) {
  app.get("/search-page", (req, res) => {
    const q = req.query.q || "";
    // VULN: query reflected into the page heading without escaping.
    res.set("Content-Type", "text/html").send(
      `<html><body><h1>Results for ${q}</h1><div id="results"></div></body></html>`
    );
  });
}

module.exports = { meta, register };
