---
id: "PHP:voku\\PhpSecurity\\Http\\SecurityHeaders"
title: "voku\\PhpSecurity\\Http\\SecurityHeaders"
source_path: "src/Http/SecurityHeaders.php"
kind: "class"
rule_ids:
  - "voku\\PhpSecurity\\Architecture\\ArchitectureRules::StricterBehaviorIsOptIn"
owners:
  - "php-security maintainers"
refs:
  - "docs/adr/0004-stricter-behavior-is-opt-in.md"
  - "docs/detection.md"
  - "docs/integration.md"
verified_by:
  - "voku\\PhpSecurity\\Tests\\Unit\\SecurityProfileAndHeadersTest"
rule_count: 1
---

# Context: SecurityHeaders

### [IMPORTANT] New or stricter security behavior is opt-in and explicit; existing defaults do not change silently.
- **ID:** `voku\PhpSecurity\Architecture\ArchitectureRules::StricterBehaviorIsOptIn`
- **Why:** Applications adopt the library step by step, from observing to enforcing; a changed default would block or alter requests without a decision by the application.
- **Owner:** php-security maintainers
- **Proof:** voku\PhpSecurity\Tests\Unit\SecurityProfileAndHeadersTest
- **Refs:** docs/adr/0004-stricter-behavior-is-opt-in.md, docs/detection.md, docs/integration.md
- **When changing:** Read docs/adr/0004-stricter-behavior-is-opt-in.md before changing a default or adding behavior that is active without configuration.

