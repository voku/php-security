<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Detection;

enum Severity: string
{
    case Low = 'low';
    case Medium = 'medium';
    case High = 'high';
    case Critical = 'critical';

    /**
     * Weight used for the anomaly score (same scale idea as the OWASP CRS).
     *
     * @return positive-int
     */
    public function weight(): int
    {
        return match ($this) {
            self::Low => 2,
            self::Medium => 3,
            self::High => 4,
            self::Critical => 5,
        };
    }
}
