# SEC-6: Auto-exclude nested Body password fields in IntrusionDetector

- **Ticket:** SEC-6
- **Lane:** BACKLOG
- **Created:** 2026-12-01T02:32:22+00:00
- **Updated:** 2026-12-01T02:32:22+00:00
- **Validation:** composer ci
- **Format version:** 1

## Agent Task Brief
IntrusionDetector::fromRules() only excludes top-level Body password fields, leaving nested fields like user[password] exposed to heuristic rules.
