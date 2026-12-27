# Integration and rollout

PHP Security supplies components; it does not install itself into an application. Integrate request inspection at the
appropriate point in your application's request lifecycle, after body parsing and before the code you want to protect.
The project is in early development and framework integrations should be tested against your application before deployment.

## Start with observation

Use `SecurityProfile::observe()` or `SecurityMonitor::detectOnly()` and configure a reporter, such as `PsrLogReporter`.
Observe mode never blocks, and without a reporter it will not produce logs. Review reports against representative traffic,
identify false positives, and add narrowly scoped [exclusions](detection.md#false-positives). Then choose an enforcing
level and test it before increasing strictness: `SecurityProfile::withPreview()` records what the next level would decide
without enforcing it, and `php-security level:advise` summarizes the recorded reports per level
(see [try the next level first](detection.md#try-the-next-level-first)). See the
[level table](detection.md#progressive-security-levels) for rule sets, thresholds and incomplete-inspection behavior.

A report-only custom rule can be added through `SecurityProfile::withAddedRules()` with `reportOnly: true`. Its findings
remain visible to reporters without contributing their score to enforcement. If a rule fails, the inspection is marked
failed; a failed report-only rule does not block the request, other failed rules do from the Standard level on. Rules, reporters and decision policies are replaceable;
see [detection](detection.md) and [reporting](reporting.md).

## Request input

`RequestInput` captures the URL path, query parameters, parsed body, cookies, the request headers besides `Authorization`
and `Proxy-Authorization`, and the names and media types of uploaded files as sent by the client. The levels below Strict
only inspect the `User-Agent` and `Referer` headers. Uploaded file contents are not inspected. `RequestInput::fromGlobals()` reads PHP globals; pass a
parsed body when PHP or the framework has not populated `$_POST`. `fromGlobalsWithJsonFallback()` can read and parse a
bounded JSON body. Symfony applications can use `RequestInput::fromHttpFoundation()`, which also decodes JSON. PSR-7 applications can use
`RequestInput::fromPsr7()` after body parsing. If the
parsed body is `null` or an empty array, it looks at the first bytes of the body to detect one which was not parsed.
`$input->withoutBody()` leaves out a body which nobody can inspect, such as encrypted bytes, and still inspects the rest.

An unparsed or unsupported body and inspection limits can produce an incomplete result. The policy determines whether to
report or block it; the default `Policy::enforce()` blocks incomplete inspections, while Basic and Standard profiles do
not (a rule which failed blocks from Standard on). An incomplete result is never evidence that all input was clean. Configure request and PHP parser limits as well:
this library cannot always determine whether the host has already truncated parsed fields.

## Frameworks and middleware

For PSR-15, register `SecurityMiddleware` after body parsing and provide a monitor and a response factory or block handler.
The middleware attaches `SecurityReport` as a request attribute. For Laravel there is [an adapter](laravel.md). Other frameworks need an application-specific adapter at
the appropriate point in their lifecycle; ensure the result is acted upon before the application processes a blocked
request and that the framework's own response and exception handling remain intact.

`SecurityProfile` offers WordPress, Laravel and generic CMS field exclusions. These match field names across an
application, not a specific route or authorization context. Review each exclusion against your forms and endpoints; use
application-specific exclusions when narrower scope is needed. A framework preset is not a replacement for integration
tests with the actual application.

For proxied deployments, configure `ClientIpResolver` with only the proxies controlled by your deployment. Do not trust
forwarded headers from arbitrary clients. If an address cannot be established safely, the resolver returns `null`.
Report context attributes are emitted as supplied: do not include raw request data, full URLs, passwords or tokens.
