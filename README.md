# PHP Security

Framework-independent security helpers for PHP 8.3+: detect suspicious input, decide, report the result to the tools
*you* use, enforce constraints and clean explicitly.

> **Status:** early development. The API may still change, and there was no independent security review.

```sh
composer require voku/php-security
```

## Overview

| I want to ...                                         | Use                                                        |
|-------------------------------------------------------|------------------------------------------------------------|
| detect attacks in a request (IDS)                     | `SecurityMonitor`, or `IntrusionDetector` for single values |
| the same as PSR-15 middleware                         | `SecurityMiddleware`                                       |
| report to logs, SIEM, event listeners, ... ([docs](docs/reporting.md)) | `Reporter` implementations                |
| decide what is blocked                                | `Policy`, or your own `DecisionPolicy`                     |
| reject NUL bytes / header injection / path traversal  | `NullByteGuard`, `HeaderValueGuard`, `PathGuard`           |
| clean user provided HTML                              | `XssSanitizer`                                             |
| remove invisible characters                           | `InvisibleCharacterSanitizer`                              |
| get the real client IP behind proxies                 | `ClientIpResolver`                                         |
| optional: ban brute force attackers ([docs](docs/fail2ban.md)) | `Integration\Fail2ban`                            |

```
input -> IntrusionDetector -> DecisionPolicy -> SecurityReport -> Reporter, Reporter, ...
                                                      |
                                                      +--> your application (block, captcha, 2FA, nothing, ...)
```

Every step can be used alone and replaced.

## Detect and report

```php
$monitor = SecurityMonitor::detectOnly([
    new PsrLogReporter($logger),                 // any PSR-3 logger
    new EventDispatcherReporter($dispatcher),    // any PSR-14 dispatcher
]);

$report = $monitor->inspectRequest(RequestInput::fromGlobals());

$report->decision;           // Decision::Allow, Report or Block
$report->result->ruleIds();  // ['SQL-001']
$report->result->score();    // 4
```

Start with `detectOnly()`, look at the reports of your real traffic, add [exclusions](docs/detection.md#false-positives),
and only then think about blocking:

```php
$monitor = new SecurityMonitor(
    IntrusionDetector::defaults(),
    Policy::enforce(threshold: 8),
    [new PsrLogReporter($logger), FilteredReporter::blockedOnly($onCallReporter)],
);

if ($monitor->inspectRequest(RequestInput::fromGlobals(), new ReportContext(clientIp: $clientIp))->isBlocked()) {
    http_response_code(403);
    exit;
}
```

Reports never contain the inspected values, so passwords and tokens do not end up in your logs.

### PSR-15

```php
// behind the middleware which parses the body
$middleware = new SecurityMiddleware($monitor, $responseFactory);

// custom handling of blocked requests, and context for the reports
$middleware = new SecurityMiddleware(
    $monitor,
    $blockedRequestHandler, // gets the report via $request->getAttribute(SecurityReport::class)
    fn (ServerRequestInterface $request) => new ReportContext(attributes: ['route' => $routeName]),
);
```

### Single values

```php
$result = IntrusionDetector::defaults()->inspect(['search' => "' or 1=1 -- "]);

$result->isClean(); // false
```

## Guards

Throw a `GuardViolation`, whose message never contains the value. They never change the input.

```php
NullByteGuard::assertNone($value);
NullByteGuard::assertNoneInArray($_POST);
HeaderValueGuard::assertSafe($subject);                          // CR, LF and other control characters
$path = PathGuard::resolveInside('/data/uploads', $fileName);    // existing files, follows symlinks
```

## Sanitizers

Only if you call them, and they tell you if something was changed.

```php
$result = (new XssSanitizer())->sanitize($html);          // via voku/anti-xss
$result->value;
$result->wasModified;

(new InvisibleCharacterSanitizer())->sanitize($text);     // keeps what emoji, Persian and Indic scripts need
```

## Client IP

```php
$clientIp = (new ClientIpResolver(trustedProxies: ['10.0.0.0/8']))->resolveFromServer();
```

Returns `null` if the client is unknown, and never falls back to the address of a proxy.

## What this is not

- **Detection is not protection.** Use parameterized queries, contextual output encoding and allow-lists. Pattern
  matching can always be bypassed, see the [known misses](tests/Corpus/known-misses.json).
- **Detection is not proof.** There are [known false positives](tests/Corpus/known-false-positives.json).
- **Sanitization is not validation**, and it is no replacement for output encoding.
- **Not a WAF.** If you need one, use the [OWASP CRS](https://coreruleset.org/).

Related: [voku/php-runtime-audit](https://github.com/voku/php-runtime-audit) checks the PHP runtime of a server, while this
package works inside of your application.

## Development

```sh
composer ci              # unit tests and PHPStan (max)
composer test:fail2ban   # needs an installed Fail2ban, but no root
```

Security issues: please see [SECURITY.md](SECURITY.md). License: [MIT](LICENSE)
