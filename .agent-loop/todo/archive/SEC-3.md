# SEC-3: Track inner-blocked request scores in CorrelatingPolicy

- **Ticket:** SEC-3
- **Lane:** READY
- **Created:** 2026-12-01T02:32:21+00:00
- **Updated:** 2026-12-01T02:58:25+00:00
- **Validation:** composer ci
- **Format version:** 1
- **Archive disposition:** completed

## Agent Task Brief
CorrelatingPolicy::decide() and decideWithContext() return Decision::Block early when innerPolicy blocks without calling tracker->trackInspection(), so blocked requests do not contribute to the sliding-window score.
