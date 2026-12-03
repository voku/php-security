# Contributing

Thank you for helping improve PHP Security. For a vulnerability or potential disclosure of sensitive data, follow
[SECURITY.md](SECURITY.md) and report it privately instead of opening a public issue or pull request.

## Setup and checks

Use PHP 8.3 or newer, Composer 2, and the PHP extensions required by Composer and the development dependencies.

```sh
composer install
composer ci
```

`composer ci` validates the package metadata, runs the unit suite, and runs PHPStan. CI also tests multiple PHP
versions and checks dependencies for known advisories. The optional Fail2ban integration tests require a local
Fail2ban installation and do not require root:

```sh
composer test:fail2ban
```

Do not run the separate Fail2ban server integration script on a workstation without understanding its effects.
When working on security detection, prefer inert test data and unit tests that do not send network requests, execute
payloads, or interfere with endpoint protection. Never include real credentials, private customer data, or sensitive
logs in a report or fixture.

## Architecture decisions

The decisions in [docs/adr](docs/adr/README.md) are also typed rules in `src/Architecture/ArchitectureRules.php`
([voku/itp-context](https://github.com/voku/itp-context)). Central classes reference them with `#[Rule(...)]`
attributes. Before changing such a class, read its rules, for example with
`vendor/bin/itp-context-summarize src/Sanitization/XssSanitizer.php`, or browse the export in
[docs/architecture-context](docs/architecture-context/index.md). After changing a rule or an attribute, regenerate the
export with `vendor/bin/itp-context-export docs/architecture-context src`. PHPStan can render its report for coding
agents with `vendor/bin/phpstan analyse --error-format=agent`
([voku/phpstan-agent-format](https://github.com/voku/phpstan-agent-format)).

## Changes

Open an issue for a substantial change so its scope and compatibility can be discussed. Keep changes focused, add
behavioral regression tests where appropriate, and update the documentation and changelog when public behavior
changes. Explain compatibility and security tradeoffs, including false positives and incomplete inspection, in the
pull request. Do not rely on pattern detection as a substitute for application-level security controls.

This library is in early development; public APIs may change. The maintainers review contributions under the
[MIT license](LICENSE).
