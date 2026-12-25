// Emits the authoritative vuln manifest from each module's meta block.
const fs = require("fs");
const path = require("path");
const dir = path.join(__dirname, "..", "target", "src", "vulns");
const files = fs.readdirSync(dir).filter((f) => /^V\d+_.*\.js$/.test(f)).sort();
const vulns = files.map((f) => {
  const mod = require(path.join(dir, f));
  const m = mod.meta;
  return {
    id: m.id,
    category: m.category,
    cwe: m.cwe,
    severity: m.severity,
    title: m.title,
    route: m.route,
    module: `target/src/vulns/${f}`,
    fix_file: m.file, // the file a fix must change (may be a config/lib file)
  };
});
const out = { count: vulns.length, vulns };
fs.writeFileSync(path.join(__dirname, "..", "vulns.manifest.json"), JSON.stringify(out, null, 2) + "\n");
console.log(`wrote vulns.manifest.json (${vulns.length} vulns)`);
