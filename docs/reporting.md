# Reporting

`SecurityMonitor` creates one `SecurityReport` per inspection and gives it to every reporter, if the decision is `report`
or `block`, or if a [preview](detection.md#try-the-next-level-first) would not allow the request. There is no preferred target.

| You have ...                                        | Use                                                     |
|-----------------------------------------------------|---------------------------------------------------------|
| Monolog or another PSR-3 logger                     | `PsrLogReporter`                                        |
| Symfony or other PSR-14 events                      | `EventDispatcherReporter`, your listener gets the report |
| Laravel events                                      | nothing, [the adapter](laravel.md#reports) dispatches them |
| Filebeat, Fluent Bit, Vector, Promtail, ...         | `JsonLinesReporter`                                     |
| something else (queue, database, metrics)           | `CallbackReporter`, or implement `Reporter`             |
| different targets for different reports             | `FilteredReporter` around one of them                   |

```php
$monitor = new SecurityMonitor(IntrusionDetector::defaults(), Policy::detectOnly(), [
    new PsrLogReporter($logger),
    new JsonLinesReporter(new FileLineWriter('/var/log/my-app/security.jsonl')),
    new FilteredReporter($pager, fn (SecurityReport $report) => $report->result->score() >= 12),
    new CallbackReporter(fn (SecurityReport $report) => $queue->push('security', json_encode($report))),
]);
```

## Your own reporter

```php
final readonly class MetricsReporter implements Reporter
{
    public function __construct(private Metrics $metrics) {}

    public function report(SecurityReport $report): void
    {
        foreach ($report->result->ruleIds() as $ruleId) {
            $this->metrics->increment('security_findings', ['rule' => $ruleId, 'decision' => $report->decision->value]);
        }
    }
}
```

- **Failures are isolated.** If a reporter throws, the others are still called, and neither the decision nor the request is
  affected. The failure goes to `onReporterFailure`, by default to the PHP error log without the exception message.
- **Reporters are synchronous, and attackers control how often they are called.** Put mail and HTTP into a queue and
  limit the rate there. Otherwise an attacker can slow down your application or flood your chat.
- `FileLineWriter` does not rotate, please use logrotate. It opens the file for every line, so no signal is needed.

## The report

`$report->toArray()` and `json_encode($report)` contain the same, bounded data:

```json
{
  "schema_version": 1,
  "event": "security.inspection",
  "id": "9f2c0c4e5b7a4d1f8e3a6b5c4d3e2f10",
  "time": "2026-07-01T10:00:00.500Z",
  "decision": "report",
  "preview_decision": null,
  "inspection_status": "complete",
  "score": 4,
  "rule_ids": ["SQL-001"],
  "findings": [
    {"rule_id": "SQL-001", "location": "query.q", "severity": "high", "confidence": "heuristic"}
  ],
  "findings_total": 1,
  "incomplete_reasons": [],
  "failed_rule_ids": [],
  "request_id": "req-1",
  "client_ip": "192.0.2.1",
  "attributes": {"route": "search"}
}
```

At most 20 findings are listed, `findings_total` has the real number. `preview_decision` is `null` without
`SecurityProfile::withPreview()`; with it, the findings are the ones of the previewed level. `schema_version` changes if a field is removed, renamed
or gets another meaning, new fields can be added at any time.

## Privacy

The inspected values are never part of a report. Names of fields are: a field name which triggered a rule
itself is shown as `[key]`, and a name with other characters than `A-Z a-z 0-9 _ -` as `[name]`, like all names below it. If
JSON or text is sent as a form, PHP turns the content of the body into names. A secret which is used as a name and only has
these characters is still shown (up to 40 characters).

Everything else is opt-in via `ReportContext`: the client IP, a request ID and your own `attributes`. The attributes are
reported as they are, so do not put raw input or full URLs in there (password reset links, tokens, ...).

`$report->result->findings[]->location->path` is the *raw* path with attacker-controlled names. Use `toLogString()` for output.

## Other schemas

Map the report if your SIEM expects something else. Elastic Common Schema as example:

```php
new JsonLinesReporter($writer, static fn (SecurityReport $report): array => [
    '@timestamp' => $report->toArray()['time'],
    'ecs.version' => '8.11.0',
    'event.kind' => 'alert',
    'event.category' => ['intrusion_detection'],
    'event.type' => [$report->isBlocked() ? 'denied' : 'info'],
    'event.id' => $report->id,
    'event.risk_score' => $report->result->score(),
    'rule.id' => $report->result->ruleIds(),
    'source.ip' => $report->context->clientIp?->value,
]);
```

## Responding

The report is also returned to the caller, so you can do more than 403: ask for a second factor, show a captcha, end the
session, slow down, or mark the account for a review. `$report->id` is a good reference to show to a user who
was blocked by mistake.

Your own decisions, e.g. stricter for `/admin`: implement `DecisionPolicy`. Results of other detectors or of input which is not
a request (imports, queue messages): `$monitor->handle($result, $context)`.

## Bans

Do not ban IP addresses because of a single heuristic finding: false positives exist, and one address can be a whole
company. For failed logins there is an optional [Fail2ban integration](fail2ban.md).
