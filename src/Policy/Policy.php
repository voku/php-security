<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Policy;

use voku\PhpSecurity\Detection\InspectionResult;
use voku\PhpSecurity\Detection\InspectionStatus;
use voku\PhpSecurity\Detection\Rule\NullByteRule;

/**
 * Turns an inspection result into a decision. Detection itself never blocks anything.
 */
final readonly class Policy implements DecisionPolicy
{
    /**
     * @param list<string> $alwaysBlockRuleIds
     */
    private function __construct(
        private bool $enforce,
        private int $threshold,
        private bool $blockIncomplete,
        private array $alwaysBlockRuleIds,
    ) {
    }

    /**
     * Never blocks. Start with this one and look at the reports first.
     */
    public static function detectOnly(): self
    {
        return new self(false, \PHP_INT_MAX, false, []);
    }

    /**
     * @param int          $threshold          anomaly score, a single high severity rule is worth 4
     * @param bool         $blockIncomplete    false = padding a request beyond the limits bypasses the detection
     * @param list<string> $alwaysBlockRuleIds
     */
    public static function enforce(
        int $threshold = 8,
        bool $blockIncomplete = true,
        array $alwaysBlockRuleIds = [NullByteRule::ID],
    ): self {
        if ($threshold < 1) {
            throw new \InvalidArgumentException('The threshold must be positive.');
        }

        return new self(true, $threshold, $blockIncomplete, $alwaysBlockRuleIds);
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

        $block = $result->score() >= $this->threshold
            || \array_intersect($this->alwaysBlockRuleIds, $result->ruleIds()) !== []
            || ($this->blockIncomplete && $result->status() !== InspectionStatus::Complete);

        return $block ? Decision::Block : Decision::Report;
    }
}
