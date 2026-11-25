<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Report;

/**
 * Connects the results with whatever you use: logs, SIEM, message queue, ticket system, ...
 *
 * Called synchronously during the request and attackers control how often. Put slow work (mail, HTTP) into a
 * queue and limit its rate there.
 */
interface Reporter
{
    /**
     * May throw, {@see \voku\PhpSecurity\SecurityMonitor} isolates reporters from each other and from the request.
     */
    public function report(SecurityReport $report): void;
}
