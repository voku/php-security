# PHP Security

**Add security signals to your PHP application without taking the choice away from your team.**

PHP Security brings request inspection, practical input guards and security reporting together in a framework-independent
library. Start by observing real traffic, tune the rules to your application, and increase enforcement when you are ready.
It works with custom PHP applications and provides building blocks for ecosystems such as WordPress and Laravel.

> **Early development:** APIs may change. The project has not had an independent security review.

```sh
composer require voku/php-security
```

For Laravel it takes [one more line](docs/laravel.md).

Needs PHP 8.3 or newer. For Laravel 12 and 13 there is a service provider with middleware, validation rules and a virus scan, see
[Laravel](docs/laravel.md).

## Security that grows with your application

- **See before you block.** Observe suspicious requests and inspect reports without interrupting users.
- **Adopt it step by step.** Choose progressive levels from observe-only to stricter enforcement; tune rules and exclusions
  against your own traffic, including ordinary requests such as `?insert=1`. Levels `Basic` and `Standard` leave
  `blockIncomplete: false` to avoid blocking large legitimate forms, so `Incomplete` inspections without
  a prior blocking finding only report unless you enable `SecurityProfile::standard()->withBlockIncomplete(true)` or
  move to `Strict`/`Max`. A rule which could not run blocks from `Standard` on.
- **Try the next level before you enforce it.** `withPreview()` records what a stricter level would decide, and
  `php-security level:advise` shows what each level would block of your recorded reports.
- **Bring your own tools.** Send reports to PSR-3 loggers, PSR-14 listeners, JSON Lines or your own reporter. Integrate with
  PSR-15 or [Laravel](docs/laravel.md) middleware, or use the components directly.
- **Build on focused components.** Use guards for NUL bytes, headers and paths, XSS sanitization powered by
  [voku/anti-xss](https://github.com/voku/anti-xss), trusted-proxy client IP resolution, upload checks with ClamAV,
  CSRF tokens, session handling, and optional response headers.
- **Escape for the right place.** Use `Escaper` for HTML, attributes, URLs and JavaScript. For HTML from users, remove attacks and repair
  the HTML, or keep only allowed tags. See [safe output](docs/output.md).
- **Migrate away from RSA.** Replace `openssl_public_encrypt()` where the same application encrypts and decrypts, with
  versioned symmetric encryption, key rotation and a migration path for existing values. Find what to migrate with
  `CryptoScanner` and the [PHP post-quantum skill](skills/php-post-quantum/SKILL.md).
- **Extend deliberately.** Add your own rules, try them in report-only mode and define the decisions that fit your application.

Installing a package does not automatically protect requests: connect it to your application and configure a reporter to
see observe-mode findings. Start with [integration and rollout](docs/integration.md), then review the
[detection levels and exclusions](docs/detection.md) for your application.

## Documentation

- [Integration and rollout](docs/integration.md) — request handling, framework integration and gradual enforcement
- [Laravel](docs/laravel.md) — middleware, configuration, uploads with a virus scan, and rules for text from users
- [Detection](docs/detection.md) — rules, limits, levels, false positives and custom rules
- [Reporting](docs/reporting.md) — loggers, events, privacy and report format
- [Safe output](docs/output.md) — which filter for which place in a page, escaping and HTML from users
- [Components](docs/components.md) — guards, sanitizers, client IPs, headers and correlation
- [Fail2ban](docs/fail2ban.md) — optional integration for confirmed events
- [Replacing `openssl_public_encrypt()`](docs/crypto.md) — authenticated symmetric encryption, key rotation and migration of existing RSA values
- [PHP post-quantum skill](skills/php-post-quantum/SKILL.md) — agent skill to inventory, rank and migrate public-key cryptography in a PHP application, with the `CryptoScanner` first pass
- [Asymmetric encryption inventory](docs/agent-prompts/asymmetric-encryption-inventory.md) — agent prompt and migration guide for `openssl_public_encrypt()` and similar calls
- [Contributing](CONTRIBUTING.md) and [security policy](SECURITY.md)

## Set the right expectations

Detection is heuristic: it can miss attacks and flag legitimate input. It does not replace parameterized queries,
contextual output encoding, authorization, validation or application-specific security controls. Sanitization is not a
substitute for output encoding. This library is not a WAF; if you need one, consider
[OWASP CRS](https://coreruleset.org/).

Inspect reports before enabling blocking, and review framework exclusions carefully: they apply by field name rather than
by route. The repository records [known misses](tests/Corpus/known-misses.json) and
[known false positives](tests/Corpus/known-false-positives.json).

Contributions: see [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: please see [SECURITY.md](SECURITY.md). License: [MIT](LICENSE)
