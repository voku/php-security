<?php

declare(strict_types=1);

/*
 * Detect and report, without a framework:
 *
 * php -S 127.0.0.1:8000 examples/detect.php
 * curl 'http://127.0.0.1:8000/?q=1+or+1=1'
 */

use voku\PhpSecurity\Detection\IntrusionDetector;
use voku\PhpSecurity\Network\ClientIpResolver;
use voku\PhpSecurity\Policy\Policy;
use voku\PhpSecurity\Report\CallbackReporter;
use voku\PhpSecurity\Report\FilteredReporter;
use voku\PhpSecurity\Report\ReportContext;
use voku\PhpSecurity\Report\SecurityReport;
use voku\PhpSecurity\Request\RequestInput;
use voku\PhpSecurity\SecurityMonitor;

require __DIR__ . '/../vendor/autoload.php';

$monitor = new SecurityMonitor(
    IntrusionDetector::defaults(),
    Policy::enforce(), // better start with Policy::detectOnly()
    [
        // replace them with what you use: PsrLogReporter, EventDispatcherReporter, JsonLinesReporter, ...
        new CallbackReporter(static function (SecurityReport $report): void {
            error_log(json_encode($report, JSON_THROW_ON_ERROR));
        }),
        FilteredReporter::blockedOnly(new CallbackReporter(static function (SecurityReport $report): void {
            error_log("This could be a message for the on-call team: {$report->id}");
        })),
    ],
);

$report = $monitor->inspectRequest(
    RequestInput::fromGlobals(),
    new ReportContext(clientIp: (new ClientIpResolver())->resolveFromServer(), attributes: ['app' => 'example']),
);

header('Content-Type: text/plain');

if ($report->isBlocked()) {
    http_response_code(403);
    echo "Blocked, reference: {$report->id}\n";
    exit;
}

echo $report->result->isClean() ? "Nothing found.\n" : "Reported.\n";
