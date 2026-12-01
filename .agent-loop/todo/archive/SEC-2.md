# SEC-2: Clarify Basic/Standard blockIncomplete=false padding-bypass risk in docs and SecurityLevel

- **Ticket:** SEC-2
- **Lane:** READY
- **Created:** 2026-12-01T02:32:21+00:00
- **Updated:** 2026-12-01T02:53:36+00:00
- **Validation:** composer ci
- **Format version:** 1
- **Archive disposition:** completed

## Agent Task Brief
Basic and Standard levels set blockIncomplete: false, meaning padding past InspectionLimits (32KB value / 2000 values / 512KB JSON) produces Report instead of Block. Clarify this trade-off in README.md, docs/detection.md, and SecurityLevel docblocks.
