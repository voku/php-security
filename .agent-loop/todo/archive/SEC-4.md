# SEC-4: Detect braced ${IFS} variable expansion in CommandInjectionRule

- **Ticket:** SEC-4
- **Lane:** READY
- **Created:** 2026-12-01T02:32:21+00:00
- **Updated:** 2026-12-01T03:01:05+00:00
- **Validation:** composer ci
- **Format version:** 1
- **Archive disposition:** completed

## Agent Task Brief
CommandInjectionRule patterns match $IFS but miss braced ${IFS} expansion such as ';cat${IFS}/etc/passwd'.
