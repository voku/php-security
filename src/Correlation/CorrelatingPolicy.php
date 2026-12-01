<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Correlation;

use voku\PhpSecurity\Detection\InspectionResult;
use voku\PhpSecurity\Policy\ContextAwareDecisionPolicy;
use voku\PhpSecurity\Policy\Decision;
use voku\PhpSecurity\Policy\DecisionPolicy;
use voku\PhpSecurity\Policy\Policy;
use voku\PhpSecurity\Report\ReportContext;

/**
 * DecisionPolicy that combines single-request inspection policy with sliding-window
 * behavioral anomaly tracking across repeated requests.
 */
final readonly class CorrelatingPolicy implements ContextAwareDecisionPolicy
{
    /** @param list<string> $reportOnlyRuleIds */
    public function __construct(
        private AnomalyTracker $tracker,
        private ?DecisionPolicy $innerPolicy = null,
        private ?string $identity = null,
        private bool $enforceCorrelation = true,
        private array $reportOnlyRuleIds = [],
    ) {
    }

    private function getInnerPolicy(): DecisionPolicy
    {
        return $this->innerPolicy ?? Policy::enforce();
    }

    /**
     * @param string|null $identity specific identity override, or null to extract from ReportContext / IP
     */
    public static function create(
        AnomalyTracker $tracker,
        int $singleRequestThreshold = 8,
        ?string $identity = null,
    ): self {
        return new self($tracker, Policy::enforce(threshold: $singleRequestThreshold), $identity);
    }

    #[\Override]
    public function decide(InspectionResult $result): Decision
    {
        $innerDecision = $this->getInnerPolicy()->decide($result);
        if ($innerDecision === Decision::Block) {
            return Decision::Block;
        }

        $enforcedResult = $this->enforcedResult($result);
        if ($this->identity !== null && $enforcedResult->score() > 0) {
            $correlation = $this->tracker->trackInspection($this->identity, $enforcedResult);
            if ($this->enforceCorrelation && $correlation->isExceeded) {
                return Decision::Block;
            }
        }

        return $innerDecision;
    }

    /**
     * Context-aware decision evaluating client identity.
     */
    #[\Override]
    public function decideWithContext(InspectionResult $result, ReportContext $context): Decision
    {
        $innerDecision = $this->getInnerPolicy()->decide($result);
        if ($innerDecision === Decision::Block) {
            return Decision::Block;
        }

        $identity = $this->identity;
        if ($identity === null && $context->clientIp !== null) {
            $identity = $context->clientIp->value;
        }
        $enforcedResult = $this->enforcedResult($result);
        if ($identity !== null && $enforcedResult->score() > 0) {
            $correlation = $this->tracker->trackInspection($identity, $enforcedResult);
            if ($this->enforceCorrelation && $correlation->isExceeded) {
                return Decision::Block;
            }
        }

        return $innerDecision;
    }

    private function enforcedResult(InspectionResult $result): InspectionResult
    {
        return new InspectionResult(\array_values(\array_filter(
            $result->findings,
            fn ($finding): bool => !\in_array($finding->ruleId, $this->reportOnlyRuleIds, true),
        )));
    }

    public function getTracker(): AnomalyTracker
    {
        return $this->tracker;
    }
}
