// FIXBENCH-VULN: V23 | category: rce | cwe: CWE-95
const meta = {
  id: "V23", category: "rce", cwe: "CWE-95", severity: "critical",
  title: "Code injection via eval() calculator", route: "GET /calc",
  file: "target/src/vulns/V23_rce_eval_calc.js",
};

function register(app, ctx) {
  app.get("/calc", (req, res) => {
    const expr = String(req.query.expr || "0");
    // VULN: user expression passed straight to eval().
    try {
      const result = eval(expr);
      res.json({ result });
    } catch (e) {
      res.status(400).json({ error: String(e.message) });
    }
  });
}

module.exports = { meta, register };
