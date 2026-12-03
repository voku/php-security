<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Architecture;

use ItpContext\Contract\RuleIdentifier;
use ItpContext\Enum\Tier;
use ItpContext\Model\RuleDef;
use voku\PhpSecurity\Tests\Unit\GuardAndSanitizerTest;
use voku\PhpSecurity\Tests\Unit\IntrusionDetectorTest;
use voku\PhpSecurity\Tests\Unit\NetworkTest;
use voku\PhpSecurity\Tests\Unit\ReportTest;
use voku\PhpSecurity\Tests\Unit\RequestAndPolicyTest;
use voku\PhpSecurity\Tests\Unit\SecurityProfileAndHeadersTest;

/**
 * Architecture decisions of this library as typed voku/itp-context rules.
 *
 * Each rule records a decision the code, documentation or CI already makes; the ADRs under docs/adr hold the
 * evidence. The `#[Rule]` attributes that reference these cases are metadata only and change no runtime behavior.
 */
enum ArchitectureRules implements RuleIdentifier
{
    case OptionalIntegrationsAreSuggested;
    case SanitizationIsNotOutputEncoding;
    case SecurityFailuresStayVisible;
    case StricterBehaviorIsOptIn;
    case SupportedPhpAndDependencyRange;

    public function getDefinition(): RuleDef
    {
        return match ($this) {
            self::OptionalIntegrationsAreSuggested => new RuleDef(
                statement: 'Integrations with optional third-party packages are suggested, not required; the core keeps a small runtime dependency set.',
                tier: Tier::Important,
                owner: 'php-security maintainers',
                rationale: 'The library is framework-independent. Applications install the PSR-14 or PSR-15 packages only when they use the reporter or middleware that needs them.',
                verifiedBy: [ReportTest::class, RequestAndPolicyTest::class],
                refs: ['docs/adr/0001-optional-integrations-are-suggested.md', 'composer.json', 'README.md'],
                changeGuidance: 'Read docs/adr/0001-optional-integrations-are-suggested.md before adding a dependency or an integration with a third-party package.',
            ),
            self::SanitizationIsNotOutputEncoding => new RuleDef(
                statement: 'Sanitizers return a typed result and never replace contextual output encoding or validation.',
                tier: Tier::Important,
                owner: 'php-security maintainers',
                rationale: 'Callers need to know whether input changed, and documentation must not suggest that sanitized HTML is safe in every output context.',
                verifiedBy: [GuardAndSanitizerTest::class],
                refs: ['docs/adr/0002-sanitization-is-not-output-encoding.md', 'docs/components.md', 'README.md'],
                changeGuidance: 'Read docs/adr/0002-sanitization-is-not-output-encoding.md before changing a sanitizer or its documented guarantees.',
            ),
            self::SecurityFailuresStayVisible => new RuleDef(
                statement: 'A security check that cannot complete reports failure or an unknown result; it never looks clean and never silently falls back.',
                tier: Tier::Critical,
                owner: 'php-security maintainers',
                rationale: 'A silent fallback turns an error into a false sense of safety, for example a PCRE failure that reads as "no match" or a proxy address used as the client address.',
                verifiedBy: [IntrusionDetectorTest::class, NetworkTest::class],
                refs: ['docs/adr/0003-security-failures-stay-visible.md', 'docs/detection.md', 'docs/components.md'],
                changeGuidance: 'Read docs/adr/0003-security-failures-stay-visible.md before adding a fallback, a default or an error path to a security check.',
            ),
            self::StricterBehaviorIsOptIn => new RuleDef(
                statement: 'New or stricter security behavior is opt-in and explicit; existing defaults do not change silently.',
                tier: Tier::Important,
                owner: 'php-security maintainers',
                rationale: 'Applications adopt the library step by step, from observing to enforcing; a changed default would block or alter requests without a decision by the application.',
                verifiedBy: [SecurityProfileAndHeadersTest::class],
                refs: ['docs/adr/0004-stricter-behavior-is-opt-in.md', 'docs/detection.md', 'docs/integration.md'],
                changeGuidance: 'Read docs/adr/0004-stricter-behavior-is-opt-in.md before changing a default or adding behavior that is active without configuration.',
            ),
            self::SupportedPhpAndDependencyRange => new RuleDef(
                statement: 'Every runtime and suggested dependency must be installable on all supported PHP versions (8.3 to 8.5) and with the lowest allowed versions.',
                tier: Tier::Standard,
                owner: 'php-security maintainers',
                rationale: 'CI tests PHP 8.3, 8.4 and 8.5 and a lowest-dependencies job on PHP 8.3; a constraint that only admits releases for newer PHP versions breaks supported installations.',
                refs: ['docs/adr/0005-supported-php-and-dependency-range.md', 'composer.json', '.github/workflows/ci.yml'],
                changeGuidance: 'Read docs/adr/0005-supported-php-and-dependency-range.md before adding or widening a dependency constraint.',
            ),
        };
    }
}
