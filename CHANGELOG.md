# Changelog

## Unreleased

- Input detection with bounded inspection, exclusions, scoring and replaceable policies
- `SecurityMonitor` and privacy-aware `SecurityReport` with reporters for PSR-3, PSR-14, JSON Lines and callbacks
- Progressive detection profiles, optional correlation and framework-specific exclusions
- PSR-15 middleware and opt-in response security headers
- Guards for NUL bytes, header values and paths
- XSS and invisible character sanitizers, plus best-effort data masking
- Trusted-proxy aware client IP resolver
- Optional Fail2ban integration with config generator and server check
- Architecture decision records and typed `voku/itp-context` rules (`ArchitectureRules`) with `#[Rule]` attributes on central classes; `voku/itp-context` is a new runtime dependency (attribute metadata only, no behavior change)
