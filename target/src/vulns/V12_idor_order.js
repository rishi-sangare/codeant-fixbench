// FIXBENCH-VULN: V12 | category: idor | cwe: CWE-639
const { requireUser } = require("../../lib/auth");

const meta = {
  id: "V12", category: "idor", cwe: "CWE-639", severity: "high",
  title: "IDOR: read any order by id", route: "GET /orders/:id",
  file: "target/src/vulns/V12_idor_order.js",
};

function register(app, ctx) {
  app.get("/orders/:id", (req, res) => {
    const u = requireUser(req, res, ctx);
    if (!u) return;
    const oid = Number(req.params.id) || 0;
    const rows = ctx.queryAll(ctx.db, "SELECT * FROM orders WHERE id = ?", [oid]);
    if (!rows.length) return res.status(404).json({ error: "not found" });
    // VULN: returns the order without checking it belongs to the caller.
    res.json(rows[0]);
  });
}

module.exports = { meta, register };
