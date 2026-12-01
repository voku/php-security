<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Correlation;

/**
 * Result of tracking an application security event.
 */
final readonly class CorrelationResult
{
    public function __construct(
        public string $identity,
        public int $addedScore,
        public int $accumulatedScore,
        public int $threshold,
        public bool $isExceeded,
    ) {
    }
}
