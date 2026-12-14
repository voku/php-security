<?php

declare(strict_types=1);

namespace voku\PhpSecurity;

use voku\PhpSecurity\Detection\Exclusion;
use voku\PhpSecurity\Detection\Rule;
use voku\PhpSecurity\Detection\Rule\BidiControlRule;
use voku\PhpSecurity\Detection\Rule\CommandInjectionRule;
use voku\PhpSecurity\Detection\Rule\ControlCharacterRule;
use voku\PhpSecurity\Detection\Rule\InvalidUtf8Rule;
use voku\PhpSecurity\Detection\Rule\NullByteRule;
use voku\PhpSecurity\Detection\Rule\PathTraversalRule;
use voku\PhpSecurity\Detection\Rule\SerializedObjectRule;
use voku\PhpSecurity\Detection\Rule\SqlInjectionRule;
use voku\PhpSecurity\Detection\Rule\SsrfRule;
use voku\PhpSecurity\Detection\Rule\StreamWrapperRule;
use voku\PhpSecurity\Detection\Rule\TemplateInjectionRule;
use voku\PhpSecurity\Detection\Rule\XssRule;
use voku\PhpSecurity\Policy\Policy;

/**
 * Progressive strictness levels (similar to PHPStan levels 0..max).
 *
 * Legacy projects can start at Observe (0) or Basic (1) without risking false-positive
 * lockouts and step up incrementally, while new projects can start directly at Strict (3) or Max (4).
 */
enum SecurityLevel: int
{
    /**
     * Level 0: Log & report only — never blocks any request. Safe Day-1 rollout for any existing app.
     */
    case Observe = 0;

    /**
     * Level 1: Minimal enforcement for legacy projects. Deterministic criticals + low-FP core rules only.
     *
     * Leaves blockIncomplete=false and blockFailed=false (incomplete or failed inspections without a blocking finding only report).
     */
    case Basic = 1;

    /**
     * Level 2: Balanced out-of-the-box default for web apps (WordPress, Laravel, CMS, custom PHP).
     *
     * Leaves blockIncomplete=false and threshold=8; use SecurityProfile::standard()->withBlockIncomplete(true) or Strict to block incomplete inspections.
     * An inspection with a rule which could not run (e.g. PCRE limit) is blocked: legitimate input does not do that, padding does.
     */
    case Standard = 2;

    /**
     * Level 3: Strict protection for modern APIs and hardened apps. Enables all rules and blocks incomplete inspections.
     */
    case Strict = 3;

    /**
     * Level 4: Maximum paranoia for greenfield security-critical projects (blocks even low-severity anomalies).
     */
    case Max = 4;

    public static function fromInput(int|string $level): self
    {
        if (\is_int($level)) {
            return self::tryFrom($level) ?? throw new \InvalidArgumentException(
                \sprintf('Unknown security level %d. Expected 0..4 or observe|basic|standard|strict|max.', $level),
            );
        }

        $normalized = \strtolower(\trim($level));

        return match ($normalized) {
            '0', 'observe', 'log', 'log_only', 'detect_only' => self::Observe,
            '1', 'basic', 'low' => self::Basic,
            '2', 'standard', 'balanced', 'medium' => self::Standard,
            '3', 'strict', 'high' => self::Strict,
            '4', 'max', 'paranoid' => self::Max,
            default => throw new \InvalidArgumentException(
                \sprintf('Unknown security level "%s". Expected 0..4 or observe|basic|standard|strict|max.', $level),
            ),
        };
    }

    /**
     * @return non-empty-list<Rule>
     */
    public function rules(): array
    {
        return match ($this) {
            self::Basic => [
                new NullByteRule(),
                new SsrfRule(),
                new SqlInjectionRule(),
                new PathTraversalRule(),
                new SerializedObjectRule(),
            ],
            self::Observe, self::Standard => [
                new NullByteRule(),
                new XssRule(),
                new SqlInjectionRule(),
                new PathTraversalRule(),
                new SerializedObjectRule(),
                new StreamWrapperRule(),
                new CommandInjectionRule(),
                new SsrfRule(),
            ],
            self::Strict, self::Max => [
                new NullByteRule(),
                new InvalidUtf8Rule(),
                new ControlCharacterRule(),
                new BidiControlRule(),
                new XssRule(),
                new SqlInjectionRule(),
                new PathTraversalRule(),
                new SerializedObjectRule(),
                new StreamWrapperRule(),
                new CommandInjectionRule(),
                new SsrfRule(),
                new TemplateInjectionRule(),
            ],
        };
    }

    /**
     * Up to Standard, only the headers which applications usually print or store are inspected. Strict and Max inspect
     * every header (besides cookies and credentials, see RequestInput), e.g. "X-Forwarded-Host" or your own "X-..." headers.
     *
     * @return list<Exclusion>
     */
    public function exclusions(): array
    {
        return match ($this) {
            self::Observe, self::Basic, self::Standard => [Exclusion::headersExcept(['User-Agent', 'Referer'])],
            self::Strict, self::Max => [],
        };
    }

    public function isEnforcing(): bool
    {
        return $this !== self::Observe;
    }

    /**
     * @return positive-int
     */
    public function threshold(): int
    {
        return match ($this) {
            self::Observe => \PHP_INT_MAX,
            self::Basic, self::Standard => 8,
            self::Strict => 4,
            self::Max => 2,
        };
    }

    public function blockIncomplete(): bool
    {
        return match ($this) {
            self::Observe, self::Basic, self::Standard => false,
            self::Strict, self::Max => true,
        };
    }

    /**
     * A failed rule (e.g. PCRE limit) is not a big form, so unlike blockIncomplete() it is already on at Standard.
     */
    public function blockFailed(): bool
    {
        return match ($this) {
            self::Observe, self::Basic => false,
            self::Standard, self::Strict, self::Max => true,
        };
    }

    /**
     * @return list<string>
     */
    public function alwaysBlockRuleIds(): array
    {
        return match ($this) {
            self::Observe => [],
            self::Basic => [NullByteRule::ID],
            // the only critical heuristic rule: its score of 5 alone would never reach the threshold of 8
            self::Standard => [NullByteRule::ID, CommandInjectionRule::ID],
            self::Strict => [NullByteRule::ID, CommandInjectionRule::ID, SsrfRule::ID],
            self::Max => [NullByteRule::ID, CommandInjectionRule::ID, SsrfRule::ID, SqlInjectionRule::ID],
        };
    }

    /**
     * @param list<string> $reportOnlyRuleIds rules that report/log without triggering a block
     */
    public function toPolicy(array $reportOnlyRuleIds = []): Policy
    {
        if (!$this->isEnforcing()) {
            return Policy::detectOnly();
        }

        return Policy::enforce(
            threshold: $this->threshold(),
            blockIncomplete: $this->blockIncomplete(),
            alwaysBlockRuleIds: $this->alwaysBlockRuleIds(),
            reportOnlyRuleIds: $reportOnlyRuleIds,
            blockFailed: $this->blockFailed(),
        );
    }
}
