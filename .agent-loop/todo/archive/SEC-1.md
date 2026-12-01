# SEC-1: Fix DataMasker prefix matching, non-string JSON values, and XML closing tag regex

- **Ticket:** SEC-1
- **Lane:** READY
- **Created:** 2026-12-01T02:32:21+00:00
- **Updated:** 2026-12-01T02:33:58+00:00
- **Validation:** composer ci
- **Format version:** 1
- **Archive disposition:** completed

## Agent Task Brief
DEFAULT_CREDENTIAL_KEYS includes PASS and AUTH, causing sensitiveKeyRegex and JSON/CLI regexes to mask unrelated words like author and passed. JSON regex skips numeric/boolean values, and XML regex can emit partial '</' on mismatched tags.
