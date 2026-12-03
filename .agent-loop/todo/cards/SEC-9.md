# SEC-9: Skip Fail2banTest unreadable-filter case when the filter stays readable

- **Ticket:** SEC-9
- **Lane:** READY
- **Created:** 2026-12-03T19:43:20+00:00
- **Updated:** 2026-12-03T19:43:20+00:00
- **Validation:** composer ci
- **Format version:** 1

## Agent Task Brief
Fail2banTest::testServerCheckUnreadableFilter performs no assertion when chmod 0000 leaves the file readable (root), so failOnRisky makes composer ci fail for root users. Mark the test skipped with a reason instead of passing silently.
