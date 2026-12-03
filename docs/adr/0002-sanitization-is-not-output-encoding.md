# 0002 Sanitization is not output encoding

Status: accepted (records existing practice)

## Context

The library offers sanitizers (`Sanitization\XssSanitizer` powered by `voku/anti-xss`,
`Sanitization\InvisibleCharacterSanitizer`) next to detection and guards.

## Decision

Sanitizers return a typed `SanitizationResult` (the value and whether it was modified) and are documented as a
defense-in-depth measure. They never replace contextual output encoding, validation or parameterized queries, and the
documentation must not claim otherwise.

## Evidence

- `src/Sanitization/XssSanitizer.php`: "Sanitization does not replace contextual output encoding"; `sanitize()`
  returns `SanitizationResult`.
- README ("Sanitization is not a substitute for output encoding") and `docs/components.md`.
- Tests: `GuardAndSanitizerTest`.

## Consequences

A sanitizer change keeps the typed result and the documented limits. New sanitization options are described with the
same caveat.
