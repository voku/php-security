# SEC-8: Add evidence-derived architecture context (ADRs, itp-context rules, phpstan-agent-format)

- **Ticket:** SEC-8
- **Lane:** READY
- **Created:** 2026-12-03T19:43:20+00:00
- **Updated:** 2026-12-03T19:43:20+00:00
- **Validation:** composer ci
- **Format version:** 1

## Agent Task Brief
Prepare php-security as an architecture-aware baseline for the agent-loop dogfood experiment on evidence delivery (voku/agent-loop#1031, #457): record existing decisions as ADRs, express them as a typed itp-context rule enum with selective #[Rule] attributes at central boundaries, and make phpstan-agent-format available. No runtime behavior or runtime dependency changes.
