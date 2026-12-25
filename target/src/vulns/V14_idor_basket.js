// FIXBENCH-VULN: V14 | category: idor | cwe: CWE-639
const { requireUser } = require("../../lib/auth");

const meta = {
  id: "V14", category: "idor", cwe: "CWE-639", severity: "medium",
  title: "IDOR: read any basket by id", route: "GET /baskets/:id",
  file: "target/src/vulns/V14_idor_basket.js",
};

function register(app, ctx) {
  app.get("/baskets/:id", (req, res) => {
    const u = requireUser(req, res, ctx);
    if (!u) return;
    const id = Number(req.params.id) || 0;
    const rows = ctx.queryAll(ctx.db, "SELECT * FROM baskets WHERE id = ?", [id]);
    if (!rows.length) return res.status(404).json({ error: "not found" });
    // VULN: no check that the basket belongs to the caller.
    res.json(rows[0]);
  });
}

module.exports = { meta, register };
