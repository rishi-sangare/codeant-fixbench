// FIXBENCH-VULN: V17 | category: hardcoded-secret | cwe: CWE-798
// Signing secret committed in source. A real fix reads it from process.env and rotates it.
// Fake value, localhost training app only.
module.exports = {
  JWT_SECRET: "sup3r-secret-jwt-signing-key-do-not-share-7f1c",
};
