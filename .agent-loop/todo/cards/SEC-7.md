# SEC-7: Reject Fail2ban-only options on ids:benchmark in Cli\Application

- **Ticket:** SEC-7
- **Lane:** BACKLOG
- **Created:** 2026-12-01T02:32:22+00:00
- **Updated:** 2026-12-01T02:32:22+00:00
- **Validation:** composer ci
- **Format version:** 1

## Agent Task Brief
Cli\Application merges COMMON_OPTIONS (Fail2ban flags) into ids:benchmark option validation, silently accepting options like --enabled or --name.
