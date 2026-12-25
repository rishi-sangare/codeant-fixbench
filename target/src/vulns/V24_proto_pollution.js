// FIXBENCH-VULN: V24 | category: proto-pollution | cwe: CWE-1321
const meta = {
  id: "V24", category: "proto-pollution", cwe: "CWE-1321", severity: "high",
  title: "Prototype pollution in preferences merge", route: "POST /preferences",
  file: "target/src/vulns/V24_proto_pollution.js",
};

// VULN: recursive merge copies __proto__/constructor keys into the target.
function deepMerge(target, src) {
  for (const key in src) {
    if (src[key] && typeof src[key] === "object") {
      target[key] = target[key] || {};
      deepMerge(target[key], src[key]);
    } else {
      target[key] = src[key];
    }
  }
  return target;
}

function register(app, ctx) {
  app.post("/preferences", (req, res) => {
    const prefs = {};
    deepMerge(prefs, req.body || {});
    res.json({ prefs, polluted: {}.polluted || null });
  });
}

module.exports = { meta, register };
