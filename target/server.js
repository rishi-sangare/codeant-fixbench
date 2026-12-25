// vuln-shop: a compact, deliberately vulnerable Express app used as the fixbench target.
// LOCALHOST-ONLY training app. Never expose this. Each vuln lives in its own module
// under src/vulns so the scanner and fixers can operate on one file at a time.
const express = require("express");
const fs = require("fs");
const path = require("path");
const { getDb, queryAll } = require("./db");
const jwtCfg = require("./config/jwt");
const apiCfg = require("./config/apikey");
const jwt = require("./lib/jwt");

const PORT = Number(process.env.VULN_SHOP_PORT || 18420);
const HOST = "127.0.0.1";

async function build() {
  const db = await getDb();
  const app = express();
  app.use(express.json());
  app.use(express.urlencoded({ extended: true }));

  // Shared context handed to every vuln module.
  const ctx = {
    db,
    queryAll,
    secrets: { JWT_SECRET: jwtCfg.JWT_SECRET, INTERNAL_API_KEY: apiCfg.INTERNAL_API_KEY },
    jwt,
    sessions: new Map(), // token -> userId
    state: { reviews_deleted: {} },
  };

  app.get("/", (_req, res) => res.json({ app: "vuln-shop", ok: true }));
  app.get("/health", (_req, res) => res.json({ ok: true }));

  // Load every vuln module (V01..V28) and let it register its routes.
  const dir = path.join(__dirname, "src", "vulns");
  const files = fs.readdirSync(dir).filter((f) => /^V\d+_.*\.js$/.test(f)).sort();
  const loaded = [];
  for (const f of files) {
    const mod = require(path.join(dir, f));
    mod.register(app, ctx);
    loaded.push(mod.meta.id);
  }
  app.locals.loaded = loaded;
  return { app, ctx, loaded };
}

if (require.main === module) {
  build().then(({ app, loaded }) => {
    app.listen(PORT, HOST, () => {
      console.log(`vuln-shop listening on http://${HOST}:${PORT} (${loaded.length} vulns: ${loaded.join(",")})`);
    });
  });
}

module.exports = { build };
