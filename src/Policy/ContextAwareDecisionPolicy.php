<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Policy;

use voku\PhpSecurity\Detection\InspectionResult;
use voku\PhpSecurity\Report\ReportContext;

/**
 * Policy capable of factoring request context (such as resolved client IP) into decisions.
 */
interface ContextAwareDecisionPolicy extends DecisionPolicy
{
    public function decideWithContext(InspectionResult $result, ReportContext $context): Decision;
}
