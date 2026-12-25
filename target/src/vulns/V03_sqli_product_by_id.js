// FIXBENCH-VULN: V03 | category: sqli | cwe: CWE-89
const meta = {
  id: "V03", category: "sqli", cwe: "CWE-89", severity: "high",
  title: "SQL injection in product lookup by id", route: "GET /products/:id",
  file: "target/src/vulns/V03_sqli_product_by_id.js",
};

function register(app, ctx) {
  app.get("/products/:id", (req, res) => {
    // VULN: path param concatenated into the SQL string (no parse/parameterize).
    const sql = `SELECT id, name, description, price FROM products WHERE hidden = 0 AND id = ${req.params.id}`;
    try {
      const rows = ctx.queryAll(ctx.db, sql);
      res.json(rows);
    } catch (e) {
      res.status(500).json({ error: String(e.message) });
    }
  });
}

module.exports = { meta, register };
