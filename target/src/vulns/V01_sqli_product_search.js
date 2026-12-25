// FIXBENCH-VULN: V01 | category: sqli | cwe: CWE-89
const meta = {
  id: "V01", category: "sqli", cwe: "CWE-89", severity: "high",
  title: "SQL injection in product search", route: "GET /products/search",
  file: "target/src/vulns/V01_sqli_product_search.js",
};

function register(app, ctx) {
  app.get("/products/search", (req, res) => {
    const q = req.query.q || "";
    // VULN: user input concatenated directly into the SQL string.
    const sql = `SELECT id, name, price FROM products WHERE hidden = 0 AND name LIKE '%${q}%'`;
    try {
      res.json(ctx.queryAll(ctx.db, sql));
    } catch (e) {
      res.status(500).json({ error: String(e.message) });
    }
  });
}

module.exports = { meta, register };
