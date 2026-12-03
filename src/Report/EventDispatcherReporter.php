<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Report;

use ItpContext\Attribute\Rule as ArchitectureRule;
use Psr\EventDispatcher\EventDispatcherInterface;
use voku\PhpSecurity\Architecture\ArchitectureRules;

/**
 * Dispatches the {@see SecurityReport} as PSR-14 event, so your listeners can do the rest.
 */
#[ArchitectureRule(ArchitectureRules::OptionalIntegrationsAreSuggested)]
final readonly class EventDispatcherReporter implements Reporter
{
    public function __construct(private EventDispatcherInterface $dispatcher)
    {
    }

    #[\Override]
    public function report(SecurityReport $report): void
    {
        $this->dispatcher->dispatch($report);
    }
}
