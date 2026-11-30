<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Correlation;

/**
 * Application security event types for correlation and behavioral anomaly scoring.
 */
enum CorrelationEvent: string
{
    case Anomaly = 'anomaly';
    case AuthFailure = 'auth_failure';
    case AuthorizationViolation = 'authz_violation';
    case RateLimitExceeded = 'rate_limit';
    case SuspiciousProbe = 'probe';

    /**
     * Default anomaly score weight per event.
     */
    public function defaultScore(): int
    {
        return match ($this) {
            self::Anomaly => 4,
            self::AuthFailure => 4,
            self::AuthorizationViolation => 6,
            self::RateLimitExceeded => 5,
            self::SuspiciousProbe => 3,
        };
    }
}
