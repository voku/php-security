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
| 1-line global intrusion protection (IDS)              | `IntrusionDetectionSystem`                      |
| progressive levels (`0`..`max`) & framework presets   | `SecurityProfile`, `SecurityLevel`, `FrameworkExclusions`  |
| detect attacks in a request (IDS pipeline)            | `SecurityMonitor` with `RequestInput`                      |
| correlate repeated attacks & auth failures            | `AnomalyTracker` with `CorrelatingPolicy`                  |
| inspect single values                                 | `IntrusionDetector`                                        |
| standalone SQL injection detection                    | `SqlInjectionRule`                    |
| the same as PSR-15 middleware                         | `SecurityMiddleware`                                       |
| send safe HTTP security response headers              | `SecurityHeaders`                                          |
| report to logs, SIEM, event listeners, ... ([docs](docs/reporting.md)) | `Reporter` implementations                |
| decide what is blocked                                | `Policy`, or your own `DecisionPolicy`                     |
| reject NUL bytes / header injection / path traversal  | `NullByteGuard`, `HeaderValueGuard`, `PathGuard`           |
| mask credentials & secrets in logs/strings/arrays     | `DataMasker`                                               |
| clean user provided HTML                              | `XssSanitizer`                                |
| remove invisible characters                           | `InvisibleCharacterSanitizer`                              |
| get the real client IP behind proxies                 | `ClientIpResolver`                                         |
| optional: ban brute force attackers ([docs](docs/fail2ban.md)) | `Integration\Fail2ban`                            |

```
RequestInput -> IntrusionDetector -> DecisionPolicy -> SecurityReport -> Reporter, Reporter, ...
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
```

Observe mode reports findings only when a reporter is configured; it does not install itself into an application. Reports do not include inspected values automatically. Context attributes are reported as supplied: do not put raw request data, full URLs, passwords or tokens in them.

---

## Progressive Levels & Framework Presets (PHPStan-style)

Like PHPStan (`0..max`), [`SecurityLevel`](src/SecurityLevel.php) provides an observe-only starting point and increasingly strict enforcement. Evaluate reports against real traffic before enabling blocking, including for new projects:

| Level | Name       | Behavior |
|-------|------------|----------|
| `0`   | `Observe`  | Log & report only — never blocks |
| `1`   | `Basic`    | Critical byte checks + low-false-positive core rules (`INPUT-001`, `SSRF-001`, `SQL-001`, `PATH-001`, `PHP-001`), `blockIncomplete: false` |
| `2`   | `Standard` | Balanced out-of-the-box web default (`+ XSS-001`, `CMD-001`, `PHP-002`), threshold `8`, `blockIncomplete: false` |
| `3`   | `Strict`   | All 12 rules, threshold `4` (blocks single high finding), `blockIncomplete: true` |
| `4`   | `Max`      | All 12 rules, threshold `2` (blocks even low-severity anomalies), `blockIncomplete: true` |

### Out-of-the-Box WordPress, Laravel & Custom PHP

```php
use voku\PhpSecurity\Http\SecurityHeaders;
use voku\PhpSecurity\IntrusionDetectionSystem;
use voku\PhpSecurity\SecurityLevel;
use voku\PhpSecurity\SecurityProfile;

// WordPress (e.g. in wp-content/mu-plugins/security.php):
// Includes broad editor field exclusions + HTTP security headers; review them for your application
IntrusionDetectionSystem::forWordPress(SecurityLevel::Observe, $logger)->protection();

// Laravel: call from middleware registered in the HTTP kernel:
IntrusionDetectionSystem::forLaravel(SecurityLevel::Standard, $logger)->protection();

// Safely extend default rules in shadow/report-only mode before blocking:
$monitor = SecurityProfile::level(SecurityLevel::Standard)
    ->forLaravel()
    ->withAddedRules([$myCustomRule], reportOnly: true)
    ->withReporters([$reporter])
    ->buildMonitor();

// Harden HTTP response headers independently or inside SecurityMiddleware:
SecurityHeaders::defaults()->send();
```

---

### What is `RequestInput`?

`RequestInput` is the normalized snapshot of the inspectable parts of an incoming request:
- **Path**: decoded URL path (checks for directory traversal, null bytes, suspicious sequences).
- **Query**: GET parameters (`$_GET`).
- **Body**: POST data (`$_POST`) or decoded JSON payloads.
- **Cookies**: cookie names and values (`$_COOKIE`).
- **Headers**: security-sensitive headers (`User-Agent`, `Referer`).
- **File names**: uploaded file names from `$_FILES` (checks for traversal/extensions, without loading large file contents into memory).

> [!IMPORTANT]
> **JSON APIs & Unparsed Bodies:** PHP automatically populates `$_POST` only for `application/x-www-form-urlencoded` and `multipart/form-data`.
> When receiving JSON (`application/json`), `$_POST` is empty! Pass the decoded JSON array to `RequestInput::fromGlobals($parsedBody)`.
> If an unparsed body is present, `Policy::enforce()` marks the inspection as `incomplete` and blocks it by default to prevent bypasses via body smuggling.

---

### Production Examples

People often copy examples straight into production. Here are complete baselines including real client IP resolution, JSON body support, request IDs for log correlation, and proper 403 responses:

#### 1. Vanilla PHP (Traditional Forms & JSON APIs)

```php
use voku\PhpSecurity\Detection\IntrusionDetector;
use voku\PhpSecurity\Network\ClientIpResolver;
use voku\PhpSecurity\Policy\Policy;
use voku\PhpSecurity\Report\PsrLogReporter;
use voku\PhpSecurity\Report\ReportContext;
use voku\PhpSecurity\Request\RequestInput;
use voku\PhpSecurity\SecurityMonitor;

// 1. Resolve client IP (configure trusted proxies explicitly when needed)
// Configure only the proxy addresses actually controlled by your deployment.
$ipResolver = new ClientIpResolver();
$clientIp = $ipResolver->resolveFromServer();

// 2. Decode JSON body if present (PHP only populates $_POST for form submissions)
$parsedBody = null;
$contentType = $_SERVER['CONTENT_TYPE'] ?? '';
if (\is_string($contentType) && \str_contains(\strtolower($contentType), 'application/json')) {
    $raw = \file_get_contents('php://input');
    if (\is_string($raw) && $raw !== '' && \json_validate($raw)) {
        $parsedBody = \json_decode($raw, true);
    }
}

// 3. Snapshot request
$input = RequestInput::fromGlobals(is_array($parsedBody) ? $parsedBody : null);

// 4. Inspect with context
$monitor = new SecurityMonitor(
    IntrusionDetector::defaults(),
    Policy::enforce(threshold: 8), // start with Policy::detectOnly() first!
    [new PsrLogReporter($logger)],
);

$context = new ReportContext(
    clientIp: $clientIp,
    requestId: $_SERVER['HTTP_X_REQUEST_ID'] ?? bin2hex(random_bytes(16)),
);

$report = $monitor->inspectRequest($input, $context);

if ($report->isBlocked()) {
    http_response_code(403);
    header('Content-Type: application/json');
    // Return a safe reference ID; never leak rule names or detected attacks to the client
    echo json_encode(['error' => 'Forbidden', 'incident_id' => $report->id]);
    exit;
}
```

#### 2. Laravel Middleware

Create `app/Http/Middleware/SecurityMonitorMiddleware.php`:

```php
namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use voku\PhpSecurity\Report\ReportContext;
use voku\PhpSecurity\Request\RequestInput;
use voku\PhpSecurity\SecurityMonitor;

final readonly class SecurityMonitorMiddleware
{
    public function __construct(
        private SecurityMonitor $monitor,
    ) {
    }

    public function handle(Request $request, Closure $next): Response
    {
        // Support JSON payloads, form-data, and empty bodies:
        $parsedBody = $request->isJson() ? $request->json()->all() : ($request->post() ?: null);
        $input = RequestInput::fromGlobals($parsedBody);

        $context = new ReportContext(
            clientIp: $request->ip(),
            requestId: $request->header('X-Request-Id'),
            attributes: [
                'route' => $request->route()?->getName(),
                'method' => $request->method(),
            ],
        );

        $report = $this->monitor->inspectRequest($input, $context);

        if ($report->isBlocked()) {
            return response()->json([
                'error' => 'Forbidden',
                'incident_id' => $report->id,
            ], 403);
        }

        return $next($request);
    }
}
```

Register it globally in `bootstrap/app.php` (Laravel 11+) or `app/Http/Kernel.php` (Laravel 10).

#### 3. Symfony Event Subscriber

Create `src/EventSubscriber/SecuritySubscriber.php`:

```php
namespace App\EventSubscriber;

use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use voku\PhpSecurity\Report\ReportContext;
use voku\PhpSecurity\Request\RequestInput;
use voku\PhpSecurity\SecurityMonitor;

final readonly class SecuritySubscriber implements EventSubscriberInterface
{
    public function __construct(
        private SecurityMonitor $monitor,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        // High priority so it runs before routing/controllers, after firewall
        return [
            KernelEvents::REQUEST => ['onKernelRequest', 256],
        ];
    }

    public function onKernelRequest(RequestEvent $event): void
    {
        if (!$event->isMainRequest()) {
            return;
        }

        $request = $event->getRequest();

        // Support JSON payloads (Symfony 6.3+ getPayload()) and standard form data:
        $parsedBody = method_exists($request, 'getPayload')
            ? $request->getPayload()->all()
            : ($request->getContentTypeFormat() === 'json' ? json_decode($request->getContent(), true) : $request->request->all());

        $input = RequestInput::fromGlobals(is_array($parsedBody) ? $parsedBody : null);

        $context = new ReportContext(
            clientIp: $request->getClientIp(),
            requestId: $request->headers->get('X-Request-Id'),
            attributes: [
                'route' => $request->attributes->get('_route'),
                'method' => $request->getMethod(),
            ],
        );

        $report = $this->monitor->inspectRequest($input, $context);

        if ($report->isBlocked()) {
            $event->setResponse(new JsonResponse([
                'error' => 'Forbidden',
                'incident_id' => $report->id,
            ], Response::HTTP_FORBIDDEN));
        }
    }
}
```

#### 4. PSR-15 Middleware

```php
// Behind the middleware that parses the body (e.g. PSR-7 body parser)
$middleware = new SecurityMiddleware($monitor, $responseFactory);

// Custom handling of blocked requests and context:
$middleware = new SecurityMiddleware(
    $monitor,
    $blockedRequestHandler, // gets the report via $request->getAttribute(SecurityReport::class)
    fn (ServerRequestInterface $request) => new ReportContext(
        clientIp: $request->getServerParams()['REMOTE_ADDR'] ?? null,
        // Add only trusted, non-sensitive metadata here.
    ),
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

`DataMasker` can reduce exposure in structured arrays and recognizable text, but text masking is best effort.
Avoid logging secrets in the first place; do not rely on masking as a guarantee.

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

Contributions: see [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: please see [SECURITY.md](SECURITY.md). License: [MIT](LICENSE)
