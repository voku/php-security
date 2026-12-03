# Architecture decision records

These records describe decisions the library already makes in its code, documentation and CI. They do not introduce
new policy. Each decision is also a typed rule in `voku\PhpSecurity\Architecture\ArchitectureRules`
([voku/itp-context](https://github.com/voku/itp-context)); central classes reference the rules with `#[Rule(...)]`
attributes. The attributes are metadata only and change no runtime behavior. A compact export of the annotated classes
lives in [`docs/architecture-context`](../architecture-context/index.md).

| ADR | Rule |
| --- | --- |
| [0001 Optional integrations are suggested, not required](0001-optional-integrations-are-suggested.md) | `OptionalIntegrationsAreSuggested` |
| [0002 Sanitization is not output encoding](0002-sanitization-is-not-output-encoding.md) | `SanitizationIsNotOutputEncoding` |
| [0003 Security failures stay visible](0003-security-failures-stay-visible.md) | `SecurityFailuresStayVisible` |
| [0004 Stricter behavior is opt-in](0004-stricter-behavior-is-opt-in.md) | `StricterBehaviorIsOptIn` |
| [0005 Supported PHP and dependency range](0005-supported-php-and-dependency-range.md) | `SupportedPhpAndDependencyRange` |

To see the rules that apply to a file, run `vendor/bin/itp-context-summarize src/Sanitization/XssSanitizer.php`.
