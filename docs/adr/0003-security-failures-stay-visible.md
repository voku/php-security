# 0003 Security failures stay visible

Status: accepted (records existing practice)

## Context

Security checks can fail for reasons unrelated to the input: a PCRE backtrack limit, inspection limits, an
unresolvable client address, a log file that cannot be written.

## Decision

A check that cannot complete reports a failure or an unknown result. It never looks clean and never silently falls back
to a weaker behavior. Whether a failure blocks is a separate, explicit policy decision.

## Evidence

- `docs/detection.md`: "`Pattern::matches()` throws if PCRE fails, so the status becomes `failed`. A plain
  `preg_match() === 1` would look clean." Inspections beyond `InspectionLimits` are `incomplete`, not clean.
- `docs/components.md`: `ClientIpResolver` "returns `null` when the client cannot be established safely".
- `docs/fail2ban.md`: "An unknown client (`null`) is never logged. A fallback to the address of a proxy would ban all
  users at once."
- Tests: `IntrusionDetectorTest` (`testPcreErrorsAreFailures`, `testFailingRuleIsNotClean`,
  `testNotInspectedInputIsNeverClean`), `NetworkTest`, `Fail2banTest` (`testWriteErrorsAreNotSilent`).

## Consequences

New code paths that depend on an optional capability, a parser or an external package fail loudly when it is not
available instead of quietly using something else.
