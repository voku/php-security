<?php

declare(strict_types=1);

// router script for the built-in web server, see FileResponseHeadersTest
require __DIR__ . '/../../src/Guard/GuardViolation.php';
require __DIR__ . '/../../src/Guard/HeaderValueGuard.php';
require __DIR__ . '/../../src/Http/SecurityHeaders.php';
require __DIR__ . '/../../src/Http/FileResponseHeaders.php';

header('Content-Type: text/html');
header("Content-Security-Policy: script-src 'unsafe-inline'");
\voku\PhpSecurity\Http\FileResponseHeaders::sandboxedInline('image/svg+xml')->send();
