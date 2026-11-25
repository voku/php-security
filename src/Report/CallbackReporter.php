<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Report;

final readonly class CallbackReporter implements Reporter
{
    /** @var \Closure(SecurityReport): void */
    private \Closure $callback;

    /**
     * @param \Closure(SecurityReport): void $callback
     */
    public function __construct(\Closure $callback)
    {
        $this->callback = $callback;
    }

    #[\Override]
    public function report(SecurityReport $report): void
    {
        ($this->callback)($report);
    }
}
