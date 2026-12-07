<?php
declare(strict_types=1);

if (PHP_VERSION_ID < 80000) {
    fwrite(STDERR, "Expected PHP 8 or later.\n");
    exit(1);
}

$signature = new ReflectionFunction('parse_str');
if ($signature->getNumberOfRequiredParameters() !== 2) {
    fwrite(STDERR, "Expected parse_str to require an explicit result parameter.\n");
    exit(1);
}

parse_str('rankr_marker=fixture', $parsed);
if ($parsed !== ['rankr_marker' => 'fixture'] || isset($rankr_marker)) {
    fwrite(STDERR, "Expected output exclusively in the supplied result array.\n");
    exit(1);
}

echo json_encode([
    'fixture' => 'php-parse-str-negative-control',
    'php_version' => PHP_VERSION,
    'result' => 'pass',
    'observed' => 'Two required parameters and output restricted to the result array.',
], JSON_THROW_ON_ERROR), PHP_EOL;
