<?php
// VULN: CWE-78 OS command injection — host concatenated into a shell command.
$host = $_GET['host'] ?? '127.0.0.1';
header('Content-Type: text/plain');
system("ping -c 1 " . $host);
