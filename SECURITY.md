# Security Policy

Please report vulnerabilities privately via
[GitHub security advisories](https://github.com/voku/php-security/security/advisories/new), not as public issue.

**A vulnerability is for example:** log or config injection, denial of service by crafted input, values leaking into
reports, input which is reported as clean without being inspected, a spoofed client IP, or a bypass of a guard.

**Not a vulnerability:** a payload which a *heuristic* rule does not recognize. Pattern matching can always be bypassed,
please open a normal issue with the payload. Bypasses of the XSS cleaning belong to
[voku/anti-xss](https://github.com/voku/anti-xss/security).
