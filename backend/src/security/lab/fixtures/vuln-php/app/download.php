<?php
// VULN: CWE-22 path traversal — file path taken from user input.
$file = $_GET['file'] ?? 'readme.txt';
$base = "/var/www/data/";
readfile($base . $file);
