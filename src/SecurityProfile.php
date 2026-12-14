<?php

declare(strict_types=1);

namespace voku\PhpSecurity;

use voku\PhpSecurity\Correlation\AnomalyTracker;
use voku\PhpSecurity\Correlation\CorrelatingPolicy;
use voku\PhpSecurity\Detection\Exclusion;
use voku\PhpSecurity\Detection\FrameworkExclusions;
use voku\PhpSecurity\Detection\InspectionLimits;
use voku\PhpSecurity\Detection\IntrusionDetector;
use voku\PhpSecurity\Detection\Rule;
use voku\PhpSecurity\Http\SecurityHeaders;
use voku\PhpSecurity\Network\ClientIpResolver;
use voku\PhpSecurity\Policy\DecisionPolicy;
use voku\PhpSecurity\Policy\Policy;
use voku\PhpSecurity\Report\Reporter;
use voku\PhpSecurity\Report\SecurityReport;

/**
 * Fluent builder for progressive, framework-aware security setups.
 *
 * Allows teams to adopt detection safely (Level 0 observe-only -> Level 4 max),
 * apply WordPress/Laravel/CMS presets, and test custom rules in report-only mode.
 */
final readonly class SecurityProfile
{
    /**
     * @param list<Rule>           $extraRules
     * @param list<Exclusion>      $exclusions
     * @param list<string>         $reportOnlyRuleIds
     * @param list<Reporter>       $reporters
     * @param list<string>|null    $alwaysBlockRuleIds
     */
    private function __construct(
        private SecurityLevel $level,
        private array $extraRules = [],
        private array $exclusions = [],
        private array $reportOnlyRuleIds = [],
        private InspectionLimits $limits = new InspectionLimits(),
        private ?int $thresholdOverride = null,
        private ?bool $blockIncompleteOverride = null,
        private ?array $alwaysBlockRuleIds = null,
        private array $reporters = [],
        private ?AnomalyTracker $tracker = null,
        private ?string $correlationIdentity = null,
        private ?SecurityLevel $previewLevel = null,
    ) {
    }

    public static function level(SecurityLevel|int|string $level): self
    {
        $resolved = $level instanceof SecurityLevel ? $level : SecurityLevel::fromInput($level);

        return new self($resolved);
    }

    public static function observe(): self
    {
        return new self(SecurityLevel::Observe);
    }

    public static function basic(): self
    {
        return new self(SecurityLevel::Basic);
    }

    public static function standard(): self
    {
        return new self(SecurityLevel::Standard);
    }

    public static function strict(): self
    {
        return new self(SecurityLevel::Strict);
    }

    public static function max(): self
    {
        return new self(SecurityLevel::Max);
    }

    public function forWordPress(): self
    {
        return $this->withExclusions(...FrameworkExclusions::wordpress());
    }

    public function forLaravel(): self
    {
        return $this->withExclusions(...FrameworkExclusions::laravel());
    }

    public function forCms(): self
    {
        return $this->withExclusions(...FrameworkExclusions::cms());
    }

    /**
     * Safely extend default rules. Pass `$reportOnly: true` to test new rules in logs before enforcing them.
     *
     * @param list<Rule> $rules
     */
    public function withAddedRules(array $rules, bool $reportOnly = false): self
    {
        $reportOnlyIds = $this->reportOnlyRuleIds;
        if ($reportOnly) {
            foreach ($rules as $rule) {
                $reportOnlyIds[] = $rule->id();
            }
        }

        return new self(
            $this->level,
            [...$this->extraRules, ...$rules],
            $this->exclusions,
            \array_values(\array_unique($reportOnlyIds)),
            $this->limits,
            $this->thresholdOverride,
            $this->blockIncompleteOverride,
            $this->alwaysBlockRuleIds,
            $this->reporters,
            $this->tracker,
            $this->correlationIdentity,
            $this->previewLevel,
        );
    }

    public function withExclusions(Exclusion ...$exclusions): self
    {
        return new self(
            $this->level,
            $this->extraRules,
            \array_values([...$this->exclusions, ...$exclusions]),
            $this->reportOnlyRuleIds,
            $this->limits,
            $this->thresholdOverride,
            $this->blockIncompleteOverride,
            $this->alwaysBlockRuleIds,
            $this->reporters,
            $this->tracker,
            $this->correlationIdentity,
            $this->previewLevel,
        );
    }

    public function withReportOnlyRules(string ...$ruleIds): self
    {
        return new self(
            $this->level,
            $this->extraRules,
            $this->exclusions,
            \array_values(\array_unique([...$this->reportOnlyRuleIds, ...$ruleIds])),
            $this->limits,
            $this->thresholdOverride,
            $this->blockIncompleteOverride,
            $this->alwaysBlockRuleIds,
            $this->reporters,
            $this->tracker,
            $this->correlationIdentity,
            $this->previewLevel,
        );
    }

    public function withLimits(InspectionLimits $limits): self
    {
        return new self(
            $this->level,
            $this->extraRules,
            $this->exclusions,
            $this->reportOnlyRuleIds,
            $limits,
            $this->thresholdOverride,
            $this->blockIncompleteOverride,
            $this->alwaysBlockRuleIds,
            $this->reporters,
            $this->tracker,
            $this->correlationIdentity,
            $this->previewLevel,
        );
    }

    /**
     * @param positive-int $threshold
     */
    public function withThreshold(int $threshold): self
    {
        return new self(
            $this->level,
            $this->extraRules,
            $this->exclusions,
            $this->reportOnlyRuleIds,
            $this->limits,
            $threshold,
            $this->blockIncompleteOverride,
            $this->alwaysBlockRuleIds,
            $this->reporters,
            $this->tracker,
            $this->correlationIdentity,
            $this->previewLevel,
        );
    }

    public function withBlockIncomplete(bool $blockIncomplete): self
    {
        return new self(
            $this->level,
            $this->extraRules,
            $this->exclusions,
            $this->reportOnlyRuleIds,
            $this->limits,
            $this->thresholdOverride,
            $blockIncomplete,
            $this->alwaysBlockRuleIds,
            $this->reporters,
            $this->tracker,
            $this->correlationIdentity,
            $this->previewLevel,
        );
    }

    /**
     * @param list<string> $ruleIds
     */
    public function withAlwaysBlockRuleIds(array $ruleIds): self
    {
        return new self(
            $this->level,
            $this->extraRules,
            $this->exclusions,
            $this->reportOnlyRuleIds,
            $this->limits,
            $this->thresholdOverride,
            $this->blockIncompleteOverride,
            $ruleIds,
            $this->reporters,
            $this->tracker,
            $this->correlationIdentity,
            $this->previewLevel,
        );
    }

    /**
     * @param list<Reporter> $reporters
     */
    public function withReporters(array $reporters): self
    {
        return new self(
            $this->level,
            $this->extraRules,
            $this->exclusions,
            $this->reportOnlyRuleIds,
            $this->limits,
            $this->thresholdOverride,
            $this->blockIncompleteOverride,
            $this->alwaysBlockRuleIds,
            [...$this->reporters, ...$reporters],
            $this->tracker,
            $this->correlationIdentity,
            $this->previewLevel,
        );
    }

    public function withCorrelation(AnomalyTracker $tracker, ?string $identity = null): self
    {
        return new self(
            $this->level,
            $this->extraRules,
            $this->exclusions,
            $this->reportOnlyRuleIds,
            $this->limits,
            $this->thresholdOverride,
            $this->blockIncompleteOverride,
            $this->alwaysBlockRuleIds,
            $this->reporters,
            $tracker,
            $identity,
            $this->previewLevel,
        );
    }

    /**
     * Try a stricter level before you switch to it: its rules and its selection of headers are used for the inspection, so
     * the reports contain what it finds, and what it would decide as "preview_decision". Requests are blocked by the level
     * of this profile only, with the findings which this level would have had. The preview uses the added rules, exclusions
     * and limits of this profile, but not its overrides of the threshold, of blockIncomplete or of the always-block rules.
     */
    public function withPreview(SecurityLevel|int|string $level): self
    {
        $resolved = $level instanceof SecurityLevel ? $level : SecurityLevel::fromInput($level);
        if ($resolved->value <= $this->level->value) {
            throw new \InvalidArgumentException('The preview level must be stricter than the level of the profile.');
        }

        return new self(
            $this->level,
            $this->extraRules,
            $this->exclusions,
            $this->reportOnlyRuleIds,
            $this->limits,
            $this->thresholdOverride,
            $this->blockIncompleteOverride,
            $this->alwaysBlockRuleIds,
            $this->reporters,
            $this->tracker,
            $this->correlationIdentity,
            $resolved,
        );
    }

    public function buildDetector(): IntrusionDetector
    {
        /** @var non-empty-list<Rule> $rules */
        $rules = [...$this->level->rules(), ...$this->extraRules];

        return IntrusionDetector::fromRules($rules, [...$this->exclusions, ...$this->level->exclusions()], $this->limits);
    }

    public function buildPolicy(): DecisionPolicy
    {
        if (!$this->level->isEnforcing()) {
            $base = Policy::detectOnly();
        } else {
            $base = Policy::enforce(
                threshold: $this->thresholdOverride ?? $this->level->threshold(),
                blockIncomplete: $this->blockIncompleteOverride ?? $this->level->blockIncomplete(),
                alwaysBlockRuleIds: $this->alwaysBlockRuleIds ?? $this->level->alwaysBlockRuleIds(),
                reportOnlyRuleIds: $this->reportOnlyRuleIds,
                blockFailed: $this->level->blockFailed() || $this->blockIncompleteOverride === true,
            );
        }

        if ($this->tracker !== null) {
            return new CorrelatingPolicy($this->tracker, $base, $this->correlationIdentity, $this->level->isEnforcing(), $this->reportOnlyRuleIds);
        }

        return $base;
    }

    public function buildMonitor(): SecurityMonitor
    {
        if ($this->previewLevel === null) {
            return new SecurityMonitor($this->buildDetector(), $this->buildPolicy(), $this->reporters);
        }

        // one inspection for both levels: with the rules of this profile, and with the rules which only the preview
        // level has (so a rule which was added to this profile is used instead of the one of the preview level)
        $rules = [...$this->level->rules(), ...$this->extraRules];
        $ruleIds = \array_map(static fn (Rule $rule): string => $rule->id(), $rules);
        $previewRuleIds = [];
        foreach ($this->previewLevel->rules() as $rule) {
            $previewRuleIds[] = $rule->id();
            if (!\in_array($rule->id(), $ruleIds, true)) {
                $rules[] = $rule;
            }
        }

        // the rules which only this level has (Observe has more rules than Basic) are report-only for the preview
        $levelRuleIds = \array_map(static fn (Rule $rule): string => $rule->id(), $this->level->rules());
        $preview = new self(
            $this->previewLevel,
            reportOnlyRuleIds: [...\array_values(\array_diff($levelRuleIds, $previewRuleIds)), ...$this->reportOnlyRuleIds],
        );

        return new SecurityMonitor(
            $this->buildDetector(),
            $this->buildPolicy(),
            $this->reporters,
            preview: new SecurityMonitor(
                IntrusionDetector::fromRules($rules, [...$this->exclusions, ...$this->previewLevel->exclusions()], $this->limits),
                $preview->buildPolicy(),
            ),
        );
    }

    /**
     * @param (callable(SecurityReport, bool): void)|null $onAttack
     * @param (callable(): void)|null                     $exitHandler
     */
    public function buildIds(
        ?ClientIpResolver $ipResolver = null,
        ?callable $onAttack = null,
        ?callable $exitHandler = null,
        ?SecurityHeaders $securityHeaders = null,
    ): IntrusionDetectionSystem {
        return new IntrusionDetectionSystem(
            $this->buildMonitor(),
            $ipResolver,
            $onAttack,
            $exitHandler,
            $securityHeaders,
        );
    }
}
