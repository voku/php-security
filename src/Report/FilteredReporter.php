<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Report;

/**
 * Only forwards some reports, e.g. blocked requests to the on-call channel and everything to the log.
 */
final readonly class FilteredReporter implements Reporter
{
    /** @var \Closure(SecurityReport): bool */
    private \Closure $condition;

    /**
     * @param \Closure(SecurityReport): bool $condition
     */
    public function __construct(private Reporter $reporter, \Closure $condition)
    {
        $this->condition = $condition;
    }

    public static function blockedOnly(Reporter $reporter): self
    {
        return new self($reporter, static fn (SecurityReport $report): bool => $report->isBlocked());
    }

    #[\Override]
    public function report(SecurityReport $report): void
    {
        if (($this->condition)($report)) {
            $this->reporter->report($report);
        }
    }
}
