# Changelog

## Unreleased

- Dependencies: require `voku/anti-xss` from its master branch (commit `7415166`, `dev-master#<commit> as 4.2.0`), together with the
  `voku/portable-utf8` 7.0 and `voku/portable-ascii` 3.0 commits that it pins, because Composer reads commit references and inline
  aliases only in the root `composer.json`; change them back to release constraints before a release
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
