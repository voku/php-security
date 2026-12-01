# Detection

`IntrusionDetector` inspects keys and values. It never modifies, logs or blocks anything. For what happens with the result, see
[reporting](reporting.md).

## Rules

| ID            | Detects                                     | Severity (score) | Confidence    |
|---------------|---------------------------------------------|------------------|---------------|
| `INPUT-001`   | NUL bytes                                   | critical (5)     | deterministic |
| `INPUT-002`   | malformed UTF-8                             | medium (3)       | deterministic |
| `INPUT-003`   | other control characters                    | low (2)          | deterministic |
| `UNICODE-001` | bidirectional overrides and isolates        | low (2)          | heuristic     |
| `XSS-001`     | XSS indicators (`voku/anti-xss`)            | high (4)         | heuristic     |
| `SQL-001`     | SQL injection indicators                    | high (4)         | heuristic     |
| `PATH-001`    | path traversal indicators                   | high (4)         | heuristic     |
| `PHP-001`     | serialized PHP objects                      | high (4)         | heuristic     |
| `PHP-002`     | dangerous stream wrappers (`phar://`, ...)  | medium (3)       | heuristic     |
| `CMD-001`     | shell command injection / RCE               | critical (5)     | heuristic     |
| `SSRF-001`    | cloud metadata IPs and dangerous schemes    | high (4)         | deterministic |
| `SSTI-001`    | server-side template injection probes       | high (4)         | heuristic     |

*Deterministic* means that the property is a fact, not that it was an attack. The severity weights are a starting point and
not calibrated with real traffic. Every rule counts once per inspection.

## Progressive Security Levels

Similar to PHPStan (`0..max`), [`SecurityLevel`](../src/SecurityLevel.php) offers an observe-only starting point and increasingly strict enforcement. Evaluate real traffic before enabling blocking:

| Level | Name | Behavior |
|-------|------|----------|
| `0` | `Observe` | Runs balanced detection rules, **never blocks** (`Decision::Report` only) |
| `1` | `Basic` | Deterministic criticals + low-false-positive core rules (`INPUT-001`, `SSRF-001`, `SQL-001`, `PATH-001`, `PHP-001`), threshold `8`, `blockIncomplete: false` |
| `2` | `Standard` | Balanced out-of-the-box web default (`+ XSS-001`, `CMD-001`, `PHP-002`), threshold `8`, `blockIncomplete: false` |
| `3` | `Strict` | All 12 rules, threshold `4` (blocks single High findings), `blockIncomplete: true` |
| `4` | `Max` | All 12 rules, threshold `2` (blocks even Low severity anomalies), `blockIncomplete: true` |

> **Incomplete and failed inspections on `Basic` and `Standard`:** Both levels set `blockIncomplete: false` so large legitimate payloads do not cause lockouts during early rollout. Until you opt in with `SecurityProfile::level(...)->withBlockIncomplete(true)` or step up to `Strict`/`Max`, any `Incomplete` or `Failed` status without a prior blocking finding returns `Decision::Report` instead of `Decision::Block`—including inputs exceeding `InspectionLimits` (`maxDepth`: 16, `maxValues`: 2,000, `maxValueBytes`: 32,768 bytes, `maxTotalBytes`: 262,144 bytes), `fromGlobalsWithJsonFallback()` bodies over `maxJsonBytes` (524,288 bytes), non-JSON/unparsed or non-`stdClass` PSR-7 object bodies, and rule failures such as PCRE backtrack errors. On `Basic` (`INPUT-001`, `SSRF-001`, `SQL-001`, `PATH-001`, `PHP-001`) and `Standard` (`threshold: 8`), only `INPUT-001` blocks alone via `alwaysBlockRuleIds`; single High findings (weight `4`) and, on `Standard`, `CMD-001` (weight `5`) only report unless combined with another rule.

Framework presets exclude rules by field name across the application, not by route or authorization. Review these exclusions carefully; use narrowly scoped rules or application-specific integration when possible.

Use [`SecurityProfile`](../src/SecurityProfile.php) to step up levels or test new rules in **report-only mode** (`withAddedRules([...], reportOnly: true)`) before enforcing them.

## "No findings" is not "clean"

| Status       | Meaning                                                                              |
|--------------|--------------------------------------------------------------------------------------|
| `complete`   | all given input was inspected by all rules                                           |
| `incomplete` | a limit was reached, the body was not parsed, or a value has an unsupported type     |
| `failed`     | a rule failed, e.g. because of the PCRE backtrack limit                              |

Use `$result->isClean()`. `Policy::enforce()` blocks incomplete inspections by default, otherwise padding a request would be
a bypass. If your application accepts big texts, raise the limits or set `blockIncomplete: false`:

```php
IntrusionDetector::defaults(limits: new InspectionLimits(maxValueBytes: 100_000, maxTotalBytes: 500_000));
```

Not inspected at all: uploaded file contents, raw bodies, and headers besides `User-Agent` and `Referer`.

JSON bodies: PHP does not parse them, so pass the decoded array to `RequestInput::fromGlobals($json)`. With PSR-7 the body
parser of your framework has to run first.

## False positives

```php
IntrusionDetector::defaults([
    Exclusion::field('html', ['XSS-001'], InputSource::Body),   // an editor field
    Exclusion::field('items.*.description', ['SQL-001']),       // "*" = one level
    Exclusion::field('import.**', ['PATH-001']),                // everything below
    Exclusion::rules(['UNICODE-001']),                          // everywhere
]);
```

Body fields with typical names of passwords (`password`, `new_password`, ...) are excluded from the *heuristic* rules by
`defaults()`. Names of fields are chosen by the client, so `Exclusion::field()` never skips the inspection of the name.

## Your own rules

```php
final class InternalHostRule implements Rule
{
    public function id(): string { return 'APP-001'; }

    public function severity(): Severity { return Severity::Medium; }

    public function confidence(): Confidence { return Confidence::Heuristic; }

    public function matches(string $value): bool { return Pattern::matches('~https?://169\.254\.~i', $value); }
}

$detector = new IntrusionDetector([...IntrusionDetector::defaultRules(), new InternalHostRule()]);
```

`Pattern::matches()` throws if PCRE fails, so the status becomes `failed`. A plain `preg_match() === 1` would look clean.
Without `defaults()` there is no default exclusion of password fields.
