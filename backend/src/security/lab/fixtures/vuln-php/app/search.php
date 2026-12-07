<?php
// VULN: CWE-79 reflected XSS — query echoed without escaping.
$q = $_GET['q'] ?? '';
echo "<!doctype html><html><body><h1>Results for: $q</h1><p>No results.</p></body></html>";
