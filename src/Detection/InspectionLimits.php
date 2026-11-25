<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Detection;

/**
 * Upper bounds per inspection. Reaching one never looks like "clean", see {@see InspectionStatus::Incomplete}.
 */
final readonly class InspectionLimits
{
    /**
     * @param int $maxValueBytes longer strings are only inspected up to this length
     */
    public function __construct(
        public int $maxDepth = 16,
        public int $maxValues = 2000,
        public int $maxValueBytes = 32_768,
        public int $maxTotalBytes = 262_144,
    ) {
        if ($maxDepth < 1 || $maxValues < 1 || $maxValueBytes < 1 || $maxTotalBytes < 1) {
            throw new \InvalidArgumentException('Inspection limits must be positive.');
        }
    }
}
