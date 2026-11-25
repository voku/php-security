<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Detection;

final readonly class InspectionResult
{
    /**
     * @param list<Finding>          $findings
     * @param list<IncompleteReason> $incompleteReasons distinct reasons
     * @param list<non-empty-string> $failedRuleIds     distinct rule IDs
     */
    public function __construct(
        public array $findings,
        public array $incompleteReasons = [],
        public array $failedRuleIds = [],
    ) {
    }

    public function status(): InspectionStatus
    {
        return match (true) {
            $this->failedRuleIds !== [] => InspectionStatus::Failed,
            $this->incompleteReasons !== [] => InspectionStatus::Incomplete,
            default => InspectionStatus::Complete,
        };
    }

    public function hasFindings(): bool
    {
        return $this->findings !== [];
    }

    /**
     * No findings *and* everything was inspected.
     */
    public function isClean(): bool
    {
        return $this->findings === [] && $this->status() === InspectionStatus::Complete;
    }

    /**
     * Every rule counts once, so a form with many fields does not inflate the score.
     *
     * @return int<0, max>
     */
    public function score(): int
    {
        $weights = [];
        foreach ($this->findings as $finding) {
            $weights[$finding->ruleId] = $finding->severity->weight();
        }

        return \max(0, \array_sum($weights));
    }

    /**
     * @return list<non-empty-string>
     */
    public function ruleIds(): array
    {
        $ids = [];
        foreach ($this->findings as $finding) {
            if (!\in_array($finding->ruleId, $ids, true)) {
                $ids[] = $finding->ruleId;
            }
        }

        return $ids;
    }

    public function hasRule(string $ruleId): bool
    {
        return \in_array($ruleId, $this->ruleIds(), true);
    }
}
