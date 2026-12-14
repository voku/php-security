<?php

declare(strict_types=1);

namespace voku\PhpSecurity;

use voku\PhpSecurity\Detection\InspectionResult;
use voku\PhpSecurity\Detection\IntrusionDetector;
use voku\PhpSecurity\Policy\ContextAwareDecisionPolicy;
use voku\PhpSecurity\Policy\Decision;
use voku\PhpSecurity\Policy\DecisionPolicy;
use voku\PhpSecurity\Policy\Policy;
use voku\PhpSecurity\Report\ReportContext;
use voku\PhpSecurity\Report\Reporter;
use voku\PhpSecurity\Report\SecurityReport;
use voku\PhpSecurity\Request\RequestInput;

/**
 * Detect, decide and report. What happens with a blocked request is up to the caller.
 */
final readonly class SecurityMonitor
{
    /** @var \Closure(\Throwable, Reporter): void */
    private \Closure $onReporterFailure;

    /**
     * @param list<Reporter>                              $reporters         called for "report" and "block", also of a preview
     * @param (\Closure(\Throwable, Reporter): void)|null $onReporterFailure null = PHP error log
     * @param self|null                                   $preview           a stricter setup to try, see SecurityProfile::withPreview():
     *                                                                       its detector inspects the requests (so it needs all rules of
     *                                                                       $detector, not more exclusions and the same limits), $policy
     *                                                                       decides on the part which $detector would have found, and the
     *                                                                       decision of its policy is only added to the report
     */
    public function __construct(
        private IntrusionDetector $detector,
        private DecisionPolicy $policy,
        private array $reporters = [],
        ?\Closure $onReporterFailure = null,
        private ?self $preview = null,
    ) {
        $this->onReporterFailure = $onReporterFailure ?? self::logFailure(...);
    }

    /**
     * Never blocks.
     *
     * @param list<Reporter> $reporters
     */
    public static function detectOnly(array $reporters): self
    {
        return new self(IntrusionDetector::defaults(), Policy::detectOnly(), $reporters);
    }

    public function inspectRequest(RequestInput $input, ReportContext $context = new ReportContext()): SecurityReport
    {
        if ($this->preview === null) {
            return $this->handle($this->detector->inspectRequest($input), $context);
        }

        $result = $this->preview->detector->inspectRequest($input);
        // a failed rule has no location: it can have failed where only the preview inspects, so this detector inspects itself
        $enforced = $result->failedRuleIds === [] ? $this->detector->partOf($result) : $this->detector->inspectRequest($input);

        return $this->report($result, $enforced, $this->preview->policy->decide($result), $context);
    }

    /**
     * For results of your own detectors or input which is not part of a request (queue messages, imports, ...).
     * There is no preview for them.
     */
    public function handle(InspectionResult $result, ReportContext $context = new ReportContext()): SecurityReport
    {
        return $this->report($result, $result, null, $context);
    }

    /**
     * @param InspectionResult $enforced the part of the result which the policy decides on
     */
    private function report(InspectionResult $result, InspectionResult $enforced, ?Decision $previewDecision, ReportContext $context): SecurityReport
    {
        $decision = $this->policy instanceof ContextAwareDecisionPolicy
            ? $this->policy->decideWithContext($enforced, $context)
            : $this->policy->decide($enforced);

        $report = SecurityReport::create($result, $decision, $context, previewDecision: $previewDecision);

        if ($decision !== Decision::Allow || ($previewDecision ?? Decision::Allow) !== Decision::Allow) {
            foreach ($this->reporters as $reporter) {
                try {
                    $reporter->report($report);
                } catch (\Throwable $e) {
                    // a broken log must not take down the application or hide the report from the other reporters
                    ($this->onReporterFailure)($e, $reporter);
                }
            }
        }

        return $report;
    }

    private static function logFailure(\Throwable $e, Reporter $reporter): void
    {
        // without the message, it might contain credentials (DSN, webhook URL, ...)
        \error_log(\sprintf('php-security: %s failed with %s in %s:%d', $reporter::class, $e::class, $e->getFile(), $e->getLine()));
    }
}
