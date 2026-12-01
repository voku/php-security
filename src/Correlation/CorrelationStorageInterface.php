<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Correlation;

/**
 * Storage backend for sliding-window anomaly event tracking.
 */
interface CorrelationStorageInterface
{
    /**
     * Records a score increment for the given identity key and returns the total score within the sliding window.
     *
     * @param string $key        identity identifier (IP address, session token, username)
     * @param int    $score      score points to add
     * @param int    $ttlSeconds duration of the sliding window in seconds
     */
    public function record(string $key, int $score, int $ttlSeconds): int;

    /**
     * Gets the current accumulated score for the given identity key.
     */
    public function getScore(string $key, int $ttlSeconds): int;

    /**
     * Clears tracked events for the given identity key.
     */
    public function reset(string $key): void;
}
