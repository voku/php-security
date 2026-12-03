# 0005 Supported PHP and dependency range

Status: accepted (records existing practice)

## Context

`composer.json` requires PHP `^8.3`. CI tests PHP 8.3, 8.4 and 8.5 and runs a lowest-dependencies job
(`composer update --prefer-lowest`) on PHP 8.3.

## Decision

Every runtime and suggested dependency constraint admits releases that install on all supported PHP versions, and the
lowest allowed version of each dependency must work.

## Evidence

- `composer.json`: `"php": "^8.3"`.
- `.github/workflows/ci.yml`: matrix `['8.3', '8.4', '8.5']`, job `lowest-dependencies` on PHP 8.3.

## Consequences

Before adding a constraint, check the PHP requirement of the lowest and the newest admitted release. A constraint that
only admits releases for newer PHP versions breaks supported installations.
