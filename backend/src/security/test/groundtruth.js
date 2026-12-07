// Ground truth for the acceptance harness.
// Each vuln fixture lists the categories that SHOULD be reported (true positives).
// Patched counterparts must NOT report those categories. Clean files must report
// nothing in the "must-not" set (false-positive probes).
export const VULN_EXPECT = {
  "sqli.py": ["sqli"],
  "cmdi.js": ["cmdi"],
  "xss.php": ["xss"],
  "traversal.go": ["path-traversal"],
  "secret.rb": ["secrets"],
  "deser.php": ["deserialization"],
  "weakcrypto.py": ["crypto"],
};
// Categories that must be ABSENT from each patched file (the fix removed them).
export const PATCHED_FIXED = {
  "sqli.py": ["sqli"],
  "cmdi.js": ["cmdi"],
  "xss.php": ["xss"],
  "traversal.go": ["path-traversal"],
  "secret.rb": ["secrets"],
  "deser.php": ["deserialization"],
  "weakcrypto.py": ["crypto"],
};
// Clean files: categories that must NOT appear (any appearance is a false positive).
export const CLEAN_FORBID = {
  "safe.py": ["sqli", "cmdi", "xss", "code-injection"],
  "safe.js": ["sqli", "cmdi", "xss"],
  "safe.php": ["sqli", "xss", "secrets"],
  "safe.go": ["sqli"],
};

// WordPress regression cases: a historical CVE, the vulnerable version and the fixed one.
// The engine must (a) correlate the CVE as confirmed for the vulnerable version and
// (b) report it as not-affecting / absent for the patched version.
export const WP_CVE_CASES = [
  { slug: "contact-form-7", type: "plugin", cve: "CVE-2020-35489", vulnerable: "5.3.1", patched: "5.3.2", class: "file-upload" },
];
