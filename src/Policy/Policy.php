<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Policy;

use voku\PhpSecurity\Detection\InspectionResult;
use voku\PhpSecurity\Detection\Rule\NullByteRule;

/**
 * Turns an inspection result into a decision. Detection itself never blocks anything.
 */
final readonly class Policy implements DecisionPolicy
{
    /** @var array<string, true> */
    private array $reportOnlyMap;

    /**
     * @param list<string> $alwaysBlockRuleIds
     * @param list<string> $reportOnlyRuleIds  rules whose findings log/report but do not contribute to blocking
     */
    private function __construct(
        private bool $enforce,
        private int $threshold,
        private bool $blockIncomplete,
        private array $alwaysBlockRuleIds,
        array $reportOnlyRuleIds,
        private bool $blockFailed,
    ) {
        $map = [];
        foreach ($reportOnlyRuleIds as $ruleId) {
            $map[$ruleId] = true;
        }
        $this->reportOnlyMap = $map;
    }

    /**
     * Never blocks. Start with this one and look at the reports first.
     */
    public static function detectOnly(): self
    {
        return new self(false, \PHP_INT_MAX, false, [], [], false);
    }

    /**
     * @param int          $threshold          anomaly score, a single high severity rule is worth 4
     * @param bool         $blockIncomplete    false = padding a request beyond the limits bypasses the detection
     * @param list<string> $alwaysBlockRuleIds
     * @param list<string> $reportOnlyRuleIds  rules that only trigger Decision::Report when testing extensions safely
     * @param bool|null    $blockFailed        block if a rule could not run (e.g. PCRE limit), unless it is a report-only rule;
     *                                         null = like $blockIncomplete
     */
    public static function enforce(
        int $threshold = 8,
        bool $blockIncomplete = true,
        array $alwaysBlockRuleIds = [NullByteRule::ID],
        array $reportOnlyRuleIds = [],
        ?bool $blockFailed = null,
    ): self {
        if ($threshold < 1) {
            throw new \InvalidArgumentException('The threshold must be positive.');
        }

        return new self(true, $threshold, $blockIncomplete, $alwaysBlockRuleIds, $reportOnlyRuleIds, $blockFailed ?? $blockIncomplete);
    }

    #[\Override]
    public function decide(InspectionResult $result): Decision
    {
        if ($result->isClean()) {
            return Decision::Allow;
        }

        if (!$this->enforce) {
            return Decision::Report;
        }

        if ($this->reportOnlyMap === []) {
            $enforcedScore = $result->score();
            $enforcedRuleIds = $result->ruleIds();
        } else {
            $seen = [];
            $enforcedScore = 0;
            foreach ($result->findings as $finding) {
                if (isset($this->reportOnlyMap[$finding->ruleId]) || isset($seen[$finding->ruleId])) {
                    continue;
                }
                $seen[$finding->ruleId] = true;
                $enforcedScore += $finding->severity->weight();
            }
            $enforcedRuleIds = \array_keys($seen);
        }

        $block = $enforcedScore >= $this->threshold
            || \array_intersect($this->alwaysBlockRuleIds, $enforcedRuleIds) !== []
            || ($this->blockIncomplete && $result->incompleteReasons !== [])
            || ($this->blockFailed && \array_diff($result->failedRuleIds, \array_keys($this->reportOnlyMap)) !== []);

        return $block ? Decision::Block : Decision::Report;
    }
}
