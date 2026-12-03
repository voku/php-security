# 0004 Stricter behavior is opt-in

Status: accepted (records existing practice)

## Context

Applications adopt the library gradually: observe reports first, tune rules and exclusions, then enforce.

## Decision

New or stricter security behavior is enabled explicitly by the application. Existing defaults and outputs do not change
silently.

## Evidence

- `docs/detection.md`: `Basic` and `Standard` keep `blockIncomplete: false` until the application calls
  `withBlockIncomplete(true)` or moves to `Strict`/`Max`.
- README: "optional response headers"; `docs/components.md`: evaluate header settings "before enabling restrictive
  settings".
- SEC-5 added `?SecurityHeaders $securityHeaders = null` to `SecurityProfile::buildIds()` as an optional parameter.
- Tests: `SecurityProfileAndHeadersTest`.

## Consequences

A new capability is selected by configuration or by constructing a different component; the default path keeps its
behavior and output.
