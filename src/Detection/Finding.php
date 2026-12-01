<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Detection;

/**
 * Deliberately does not contain the inspected value, so it cannot leak into logs.
 */
final readonly class Finding
{
    /**
     * @param non-empty-string $ruleId
     */
    public function __construct(
        public string $ruleId,
        public InputLocation $location,
        public Severity $severity,
        public Confidence $confidence,
    ) {
    }
}
