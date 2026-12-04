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
- `DataMasker` also masks bracket and long-prefixed array keys (`user[password]`, `x[password][0]`, `card[pin]` in strict mode),
  keeps every array key unchanged, and walks shared or cyclic `stdClass` graphs once instead of expanding them
- Trusted-proxy aware client IP resolver
- Optional Fail2ban integration with config generator and server check
