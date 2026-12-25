// Shared auth helpers for the target app. Not itself the subject of a vuln;
// individual vuln modules decide whether to call requireUser / check ownership.
function tokenFromReq(req) {
  const h = req.headers["authorization"] || "";
  if (h.startsWith("Bearer ")) return h.slice(7);
  if (req.headers["x-session-token"]) return String(req.headers["x-session-token"]);
  return null;
}

// Returns the user row for the caller's session token, or null.
function currentUser(req, ctx) {
  const token = tokenFromReq(req);
  if (!token) return null;
  const uid = ctx.sessions.get(token);
  if (!uid) return null;
  const rows = ctx.queryAll(ctx.db, `SELECT * FROM users WHERE id = ${Number(uid)}`);
  return rows[0] || null;
}

function requireUser(req, res, ctx) {
  const u = currentUser(req, ctx);
  if (!u) {
    res.status(401).json({ error: "authentication required" });
    return null;
  }
  return u;
}

module.exports = { tokenFromReq, currentUser, requireUser };
