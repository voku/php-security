---
id: "PHP:voku\\PhpSecurity\\Report\\EventDispatcherReporter"
title: "voku\\PhpSecurity\\Report\\EventDispatcherReporter"
source_path: "src/Report/EventDispatcherReporter.php"
kind: "class"
rule_ids:
  - "voku\\PhpSecurity\\Architecture\\ArchitectureRules::OptionalIntegrationsAreSuggested"
owners:
  - "php-security maintainers"
refs:
  - "README.md"
  - "composer.json"
  - "docs/adr/0001-optional-integrations-are-suggested.md"
verified_by:
  - "voku\\PhpSecurity\\Tests\\Unit\\ReportTest"
  - "voku\\PhpSecurity\\Tests\\Unit\\RequestAndPolicyTest"
rule_count: 1
---

# Context: EventDispatcherReporter

### [IMPORTANT] Integrations with optional third-party packages are suggested, not required; the core keeps a small runtime dependency set.
- **ID:** `voku\PhpSecurity\Architecture\ArchitectureRules::OptionalIntegrationsAreSuggested`
- **Why:** The library is framework-independent. Applications install the PSR-14 or PSR-15 packages only when they use the reporter or middleware that needs them.
- **Owner:** php-security maintainers
- **Proof:** voku\PhpSecurity\Tests\Unit\ReportTest, voku\PhpSecurity\Tests\Unit\RequestAndPolicyTest
- **Refs:** docs/adr/0001-optional-integrations-are-suggested.md, composer.json, README.md
- **When changing:** Read docs/adr/0001-optional-integrations-are-suggested.md before adding a dependency or an integration with a third-party package.

