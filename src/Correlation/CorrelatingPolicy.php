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
        return $this->decideForIdentity($result, $this->identity);
    }

    /**
     * Context-aware decision evaluating client identity.
     */
    #[\Override]
    public function decideWithContext(InspectionResult $result, ReportContext $context): Decision
    {
        return $this->decideForIdentity($result, $this->identity ?? $context->clientIp?->value);
    }

    private function decideForIdentity(InspectionResult $result, ?string $identity): Decision
    {
        $innerDecision = $this->getInnerPolicy()->decide($result);

        $enforcedResult = $this->enforcedResult($result);
        $correlationExceeded = false;
        if ($identity !== null && $enforcedResult->score() > 0) {
            $correlation = $this->tracker->trackInspection($identity, $enforcedResult);
            $correlationExceeded = $this->enforceCorrelation && $correlation->isExceeded;
        }

        if ($innerDecision === Decision::Block || $correlationExceeded) {
            return Decision::Block;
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
