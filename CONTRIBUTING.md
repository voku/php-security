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

The adapter in `src/Laravel` has tests of its own in `tests-laravel`, because Laravel needs an alias for `voku/portable-ascii`,
and Composer only accepts one from the application itself:

```sh
composer ci:laravel
```

Do not run the separate Fail2ban server integration script on a workstation without understanding its effects.
When working on security detection, prefer inert test data and unit tests that do not send network requests, execute
payloads, or interfere with endpoint protection. Never include real credentials, private customer data, or sensitive
logs in a report or fixture.

## Agent Loop for Claude Code

Agent Loop is a development dependency. From a normal project checkout, install
the Composer dependencies, inspect the host status, and preview the managed
assets before changing them:

```sh
composer install
vendor/bin/agent-loop setup host-status --agent=claude --format=json
vendor/bin/agent-loop setup install-assets --agent=claude --dry-run
```

An existing checkout whose local `composer.lock` still holds an older Agent Loop
refuses `composer install`. Run `composer update voku/agent-loop --with-all-dependencies`
there instead.

If the preview is appropriate, rerun `setup install-assets --agent=claude`
without `--dry-run`. Recheck host status and follow its next action if it
reports one. Start a fresh Claude Code session so it can load the assets.
Do not reset existing project state or change a pinned experiment checkout
to update the normal development setup.

## Changes

Open an issue for a substantial change so its scope and compatibility can be discussed. Keep changes focused, add
behavioral regression tests where appropriate, and update the documentation and changelog when public behavior
changes. Explain compatibility and security tradeoffs, including false positives and incomplete inspection, in the
pull request. Do not rely on pattern detection as a substitute for application-level security controls.

This library is in early development; public APIs may change. The maintainers review contributions under the
[MIT license](LICENSE).
