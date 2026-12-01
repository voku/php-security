# SEC-5: Add SecurityHeaders parameter to SecurityProfile::buildIds() and no-store on IDS 403

- **Ticket:** SEC-5
- **Lane:** BACKLOG
- **Created:** 2026-12-01T02:32:21+00:00
- **Updated:** 2026-12-01T02:32:21+00:00
- **Validation:** composer ci
- **Format version:** 1

## Agent Task Brief
SecurityProfile::buildIds() omits ?SecurityHeaders $securityHeaders = null, and IntrusionDetectionSystem::defaultOnAttack() omits Cache-Control: no-store on 403 responses.
