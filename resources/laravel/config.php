<?php

declare(strict_types=1);

// What the options mean: https://github.com/voku/php-security/blob/main/docs/laravel.md

return [

    // observe (never blocks), basic, standard, strict or max. Look at the reports before you enforce anything.
    'level' => env('PHP_SECURITY_LEVEL', 'observe'),

    // A stricter level to try: it blocks nothing, but the reports contain what it would have decided.
    'preview' => env('PHP_SECURITY_PREVIEW'),

    // Where the reports go: a channel of config/logging.php, null = the default channel, false = no log.
    // Every report is also dispatched as an event: voku\PhpSecurity\Report\SecurityReport.
    'log_channel' => env('PHP_SECURITY_LOG_CHANNEL'),

    // Adds the address of the client to the reports. This is personal data in many countries.
    'report_client_ip' => false,

    // Input which looks like an attack but is none, as narrow as possible. "field" is a path like "items.*.html" ("*" = one level,
    // "**" at the end = everything below). Everything else is optional: "rules" (default: all), "source" (path, query, body, cookie,
    // header or file_name) and "paths" of your application, as in $request->is().
    'exclusions' => [
        // ['field' => 'article.html', 'rules' => ['XSS-001'], 'source' => 'body', 'paths' => ['admin/articles*']],
    ],

    // Paths with a body which nobody can inspect, e.g. raw or encrypted bytes, or a webhook with a signature. The rest of these requests
    // is still inspected.
    'opaque_bodies' => [
        // 'webhooks/*',
    ],

    // Longer input is not inspected completely. Basic and Standard only report this, Strict and Max block it.
    'limits' => [
        'depth' => 16,
        'values' => 2_000,
        'value_bytes' => 32_768,
        'total_bytes' => 262_144,
    ],

    // For the virus scan of the SafeUpload rule, e.g. "unix:///var/run/clamav/clamd.ctl" or "tcp://127.0.0.1:3310".
    'clamav' => [
        'address' => env('CLAMAV_ADDRESS'),
        'timeout' => 30,
    ],

];
