---
id: "PHP:voku\\PhpSecurity\\Network\\ClientIpResolver"
title: "voku\\PhpSecurity\\Network\\ClientIpResolver"
source_path: "src/Network/ClientIpResolver.php"
kind: "class"
rule_ids:
  - "voku\\PhpSecurity\\Architecture\\ArchitectureRules::SecurityFailuresStayVisible"
owners:
  - "php-security maintainers"
refs:
  - "docs/adr/0003-security-failures-stay-visible.md"
  - "docs/components.md"
  - "docs/detection.md"
verified_by:
  - "voku\\PhpSecurity\\Tests\\Unit\\IntrusionDetectorTest"
  - "voku\\PhpSecurity\\Tests\\Unit\\NetworkTest"
rule_count: 1
---

# Context: ClientIpResolver

### [CRITICAL] A security check that cannot complete reports failure or an unknown result; it never looks clean and never silently falls back.
- **ID:** `voku\PhpSecurity\Architecture\ArchitectureRules::SecurityFailuresStayVisible`
- **Why:** A silent fallback turns an error into a false sense of safety, for example a PCRE failure that reads as "no match" or a proxy address used as the client address.
- **Owner:** php-security maintainers
- **Proof:** voku\PhpSecurity\Tests\Unit\IntrusionDetectorTest, voku\PhpSecurity\Tests\Unit\NetworkTest
- **Refs:** docs/adr/0003-security-failures-stay-visible.md, docs/detection.md, docs/components.md
- **When changing:** Read docs/adr/0003-security-failures-stay-visible.md before adding a fallback, a default or an error path to a security check.

