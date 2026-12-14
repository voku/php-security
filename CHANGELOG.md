# Changelog

## Unreleased

- Input detection with bounded inspection, exclusions, scoring and replaceable policies
- `SecurityMonitor` and privacy-aware `SecurityReport` with reporters for PSR-3, PSR-14, JSON Lines and callbacks
- Progressive detection profiles, optional correlation and framework-specific exclusions
- PSR-15 middleware and opt-in response security headers
- Guards for NUL bytes, header values and paths
- XSS and invisible character sanitizers, plus best-effort data masking
- `DataMasker` masks prefixed and header-style keys (`new_password`, `client_secret`, `X-Api-Key`, `Authorization`, `Cookie`) and
  common log formats: raw query strings, header/YAML/INI lines, JSON-escaped text, var_dump/var_export/serialize dumps,
  connection strings and URL or CLI credentials
- Trusted-proxy aware client IP resolver
- Optional Fail2ban integration with config generator and server check
- Security audit: the command, SQL and template rules and `DataMasker` need linear time for padded input (long runs of
  line breaks, dashes, `{{` or opened blocks); before, such padding disabled a rule (PCRE limit) or needed seconds
- `DataMasker` masks a block without an end (CDATA section, JSON object or array, var_dump/print_r/var_export block,
  Xdebug string) up to the end of the input
- The correlation storages are bounded: `InMemoryStorage` keeps at most 10,000 identities and `FileStorage` removes the
  files of expired identities (`FileStorage::purge()`)
- `NullByteGuard::assertNoneInArray()` also checks `stdClass` objects and `SecurityHeaders` rejects invalid header names
