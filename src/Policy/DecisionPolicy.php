<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Policy;

use voku\PhpSecurity\Detection\InspectionResult;

/**
 * Implement it if {@see Policy} does not fit, e.g. for different thresholds per route.
 */
interface DecisionPolicy
{
    public function decide(InspectionResult $result): Decision;
}
