# 0001 Optional integrations are suggested, not required

Status: accepted (records existing practice)

## Context

PHP Security is a framework-independent library. Some components integrate with interfaces from other packages:
`Report\EventDispatcherReporter` needs a PSR-14 event dispatcher, `Http\SecurityMiddleware` needs PSR-7, PSR-15 and
PSR-17.

## Decision

Packages needed only by an optional integration are listed in `suggest` (with the component that needs them) and in
`require-dev` for the test suite, not in `require`. The core runtime dependency set stays small: PHP, `psr/log`,
`voku/anti-xss` and `voku/itp-context` (dependency-free rule metadata used by the `#[Rule]` attributes, see the
[index](README.md)). An application that does not use an integration does not install its packages.

## Evidence

- `composer.json`: `suggest` lists `psr/event-dispatcher`, `psr/http-factory`, `psr/http-message` and
  `psr/http-server-middleware`; the same packages are in `require-dev`.
- README: "framework-independent library"; "Bring your own tools".
- Tests: `ReportTest` (PSR-14 reporter), `RequestAndPolicyTest` (PSR-15 middleware).
- `ReportTest::testCoreDoesNotDependOnIntegrations`: code under `src/` outside `Integration/` and `Cli/` must not
  reference the optional Fail2ban integration.

## Consequences

A new integration with a third-party package follows the same pattern: the package goes to `suggest` and
`require-dev`, the integration is a separate class the application chooses to use, and the documentation names the
package to install.
