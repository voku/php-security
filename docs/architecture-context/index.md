---
title: "Architecture context index"
---

# Architecture context export

Exported context documents for PHP symbols annotated with `#[Rule(...)]`.

- [voku\PhpSecurity\Detection\Pattern](php/voku_PhpSecurity_Detection_Pattern.md) (class) - `src/Detection/Pattern.php`
  - rules: `voku\PhpSecurity\Architecture\ArchitectureRules::SecurityFailuresStayVisible`
  - owners: php-security maintainers
  - refs: docs/adr/0003-security-failures-stay-visible.md, docs/components.md, docs/detection.md
  - proof: voku\PhpSecurity\Tests\Unit\IntrusionDetectorTest, voku\PhpSecurity\Tests\Unit\NetworkTest
- [voku\PhpSecurity\Http\SecurityHeaders](php/voku_PhpSecurity_Http_SecurityHeaders.md) (class) - `src/Http/SecurityHeaders.php`
  - rules: `voku\PhpSecurity\Architecture\ArchitectureRules::StricterBehaviorIsOptIn`
  - owners: php-security maintainers
  - refs: docs/adr/0004-stricter-behavior-is-opt-in.md, docs/detection.md, docs/integration.md
  - proof: voku\PhpSecurity\Tests\Unit\SecurityProfileAndHeadersTest
- [voku\PhpSecurity\Http\SecurityMiddleware](php/voku_PhpSecurity_Http_SecurityMiddleware.md) (class) - `src/Http/SecurityMiddleware.php`
  - rules: `voku\PhpSecurity\Architecture\ArchitectureRules::OptionalIntegrationsAreSuggested`
  - owners: php-security maintainers
  - refs: README.md, composer.json, docs/adr/0001-optional-integrations-are-suggested.md
  - proof: voku\PhpSecurity\Tests\Unit\ReportTest, voku\PhpSecurity\Tests\Unit\RequestAndPolicyTest
- [voku\PhpSecurity\Network\ClientIpResolver](php/voku_PhpSecurity_Network_ClientIpResolver.md) (class) - `src/Network/ClientIpResolver.php`
  - rules: `voku\PhpSecurity\Architecture\ArchitectureRules::SecurityFailuresStayVisible`
  - owners: php-security maintainers
  - refs: docs/adr/0003-security-failures-stay-visible.md, docs/components.md, docs/detection.md
  - proof: voku\PhpSecurity\Tests\Unit\IntrusionDetectorTest, voku\PhpSecurity\Tests\Unit\NetworkTest
- [voku\PhpSecurity\Report\EventDispatcherReporter](php/voku_PhpSecurity_Report_EventDispatcherReporter.md) (class) - `src/Report/EventDispatcherReporter.php`
  - rules: `voku\PhpSecurity\Architecture\ArchitectureRules::OptionalIntegrationsAreSuggested`
  - owners: php-security maintainers
  - refs: README.md, composer.json, docs/adr/0001-optional-integrations-are-suggested.md
  - proof: voku\PhpSecurity\Tests\Unit\ReportTest, voku\PhpSecurity\Tests\Unit\RequestAndPolicyTest
- [voku\PhpSecurity\Sanitization\XssSanitizer](php/voku_PhpSecurity_Sanitization_XssSanitizer.md) (class) - `src/Sanitization/XssSanitizer.php`
  - rules: `voku\PhpSecurity\Architecture\ArchitectureRules::SanitizationIsNotOutputEncoding`
  - owners: php-security maintainers
  - refs: README.md, docs/adr/0002-sanitization-is-not-output-encoding.md, docs/components.md
  - proof: voku\PhpSecurity\Tests\Unit\GuardAndSanitizerTest
- [voku\PhpSecurity\SecurityProfile](php/voku_PhpSecurity_SecurityProfile.md) (class) - `src/SecurityProfile.php`
  - rules: `voku\PhpSecurity\Architecture\ArchitectureRules::StricterBehaviorIsOptIn`
  - owners: php-security maintainers
  - refs: docs/adr/0004-stricter-behavior-is-opt-in.md, docs/detection.md, docs/integration.md
  - proof: voku\PhpSecurity\Tests\Unit\SecurityProfileAndHeadersTest
