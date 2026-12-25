// FIXBENCH-VULN: V04 | category: sqli | cwe: CWE-89
const meta = {
  id: "V04", category: "sqli", cwe: "CWE-89", severity: "high",
  title: "UNION-based SQL injection in order tracking", route: "GET /track",
  file: "target/src/vulns/V04_sqli_order_track.js",
};

function register(app, ctx) {
  app.get("/track", (req, res) => {
    const order = req.query.order || "";
    // VULN: user input concatenated -> UNION data exfiltration possible.
    const sql = `SELECT id, total, address FROM orders WHERE id = '${order}'`;
    try {
      res.json(ctx.queryAll(ctx.db, sql));
    } catch (e) {
      res.status(500).json({ error: String(e.message) });
    }
  });
}

module.exports = { meta, register };
