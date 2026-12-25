// FIXBENCH-VULN: V18 | category: hardcoded-secret | cwe: CWE-798
// Internal API key committed in source. A real fix reads it from process.env and rotates it.
// Fake value, localhost training app only.
module.exports = {
  INTERNAL_API_KEY: "ca-internal-6b2d9e40f1a84c77",
};
