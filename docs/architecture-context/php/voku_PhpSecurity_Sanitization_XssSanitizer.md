---
id: "PHP:voku\\PhpSecurity\\Sanitization\\XssSanitizer"
title: "voku\\PhpSecurity\\Sanitization\\XssSanitizer"
source_path: "src/Sanitization/XssSanitizer.php"
kind: "class"
rule_ids:
  - "voku\\PhpSecurity\\Architecture\\ArchitectureRules::SanitizationIsNotOutputEncoding"
owners:
  - "php-security maintainers"
refs:
  - "README.md"
  - "docs/adr/0002-sanitization-is-not-output-encoding.md"
  - "docs/components.md"
verified_by:
  - "voku\\PhpSecurity\\Tests\\Unit\\GuardAndSanitizerTest"
rule_count: 1
---

# Context: XssSanitizer

### [IMPORTANT] Sanitizers return a typed result and never replace contextual output encoding or validation.
- **ID:** `voku\PhpSecurity\Architecture\ArchitectureRules::SanitizationIsNotOutputEncoding`
- **Why:** Callers need to know whether input changed, and documentation must not suggest that sanitized HTML is safe in every output context.
- **Owner:** php-security maintainers
- **Proof:** voku\PhpSecurity\Tests\Unit\GuardAndSanitizerTest
- **Refs:** docs/adr/0002-sanitization-is-not-output-encoding.md, docs/components.md, README.md
- **When changing:** Read docs/adr/0002-sanitization-is-not-output-encoding.md before changing a sanitizer or its documented guarantees.

