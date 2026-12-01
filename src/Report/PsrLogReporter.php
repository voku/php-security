<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Report;

use Psr\Log\LoggerInterface;
use Psr\Log\LogLevel;

/**
 * Any PSR-3 logger, e.g. Monolog with its handlers for Sentry, Slack, Syslog, Graylog, ...
 */
final readonly class PsrLogReporter implements Reporter
{
    public function __construct(
        private LoggerInterface $logger,
        private string $reportLevel = LogLevel::NOTICE,
        private string $blockLevel = LogLevel::WARNING,
    ) {
    }

    #[\Override]
    public function report(SecurityReport $report): void
    {
        $this->logger->log(
            $report->isBlocked() ? $this->blockLevel : $this->reportLevel,
            'Security inspection: {decision} (score {score}, {inspection_status})',
            $report->toArray(),
        );
    }
}
