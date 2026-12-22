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
| `1` | `Basic` | Deterministic criticals + low-false-positive core rules (`INPUT-001`, `SSRF-001`, `SQL-001`, `PATH-001`, `PHP-001`), threshold `8`, `blockIncomplete: false`, a failed rule only reports |
| `2` | `Standard` | Balanced out-of-the-box web default (`+ XSS-001`, `CMD-001`, `PHP-002`), threshold `8`, `CMD-001` blocks alone, a failed rule blocks, `blockIncomplete: false` |
| `3` | `Strict` | All 12 rules, all request headers, threshold `4` (blocks single High findings), `blockIncomplete: true` |
| `4` | `Max` | All 12 rules, all request headers, threshold `2` (blocks even Low severity anomalies), `blockIncomplete: true` |

> **Incomplete inspections on `Basic` and `Standard`:** Both levels set `blockIncomplete: false` so large legitimate payloads do not cause lockouts during early rollout. Until you opt in with `SecurityProfile::level(...)->withBlockIncomplete(true)` or step up to `Strict`/`Max`, an `Incomplete` status without a prior blocking finding returns `Decision::Report` instead of `Decision::Block`—including inputs exceeding `InspectionLimits` (`maxDepth`: 16, `maxValues`: 2,000, `maxValueBytes`: 32,768 bytes, `maxTotalBytes`: 262,144 bytes), `fromGlobalsWithJsonFallback()` bodies over `maxJsonBytes` (524,288 bytes) and non-JSON/unparsed or non-`stdClass` PSR-7 object bodies.
>
> **Failed rules:** A rule which could not run (e.g. a PCRE backtrack error) only reports on `Basic` and blocks from `Standard` on, also with `withBlockIncomplete(false)`: a big legitimate form reaches a limit, it does not break a rule. A failed report-only rule never blocks.
>
> **Single findings:** On `Basic` and `Standard` (`threshold: 8`) a single High finding (weight `4`) only reports unless it is combined with another rule. `INPUT-001` blocks alone on both levels and `CMD-001` on `Standard` (`alwaysBlockRuleIds`). `CMD-001` also matches text *about* commands, such as ``Run `ls -la` to list the files``: exclude such fields (see [false positives](#false-positives)) or go back to `withAlwaysBlockRuleIds(['INPUT-001'])`.

### Headers

`Observe`, `Basic` and `Standard` inspect the `User-Agent` and `Referer` headers. `Strict` and `Max` inspect every request
header, besides `Authorization` and `Proxy-Authorization` (credentials) and `Cookie` (inspected as cookies). The levels do
this with `Exclusion::headersExcept(['User-Agent', 'Referer'])`, and `IntrusionDetector::defaults()` has the same exclusion.
A detector which you build from rules without it inspects all headers of a `RequestInput`. Headers which a level does
not inspect still count towards the inspection limits; they come after the query, body and cookies.

### Try the next level first

```php
$monitor = SecurityProfile::standard()
    ->withPreview(SecurityLevel::Strict)
    ->withReporters([new JsonLinesReporter(new FileLineWriter('/var/log/my-app/security.jsonl'))])
    ->buildMonitor();
```

The request is inspected once, with everything the stricter level inspects. The decision is still the one of `Standard`;
what `Strict` would have decided is in `preview_decision` of the report, and a request which only the preview would block
is reported too. The findings of such a report are the ones of the stricter level.

```sh
vendor/bin/php-security level:advise --reports=/var/log/my-app/security.jsonl --level=strict
```

This counts, for every level, the recorded reports which the level would block, and with `--level` it lists the rules
and fields of the reports which this level would block in addition. Its limits: only reported requests are in the file,
a level is only judged correctly from reports of a setup which inspects at least as much (the level itself, a stricter
one, or a preview of it), the extra rules, exclusions and overrides of your profile are not known to the command, a
report lists at most 20 findings, and it does not say in which field a rule failed.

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

Not inspected at all: uploaded file contents, raw bodies, and on the levels below `Strict` the headers besides
`User-Agent` and `Referer`.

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
`defaults()` and the levels, but only at the top level of the body: in a list such as `ids[]`, the client chooses the keys,
so `ids[password]` is inspected. If a form of your application has a nested password, exclude exactly this field, e.g. with
`Exclusion::field('user.password', ['SQL-001', 'XSS-001', 'CMD-001'], InputSource::Body)`. Names of fields are chosen by the client, so `Exclusion::field()` never skips the inspection of the name.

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
