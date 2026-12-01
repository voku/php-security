<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Correlation;

use voku\PhpSecurity\Detection\InspectionResult;
use voku\PhpSecurity\Network\ClientIpResolver;
use voku\PhpSecurity\Request\RequestInput;

/**
 * Correlates security findings, authentication failures, permission violations,
 * and rate-limit anomalies over a sliding time window per identity/client.
 */
final readonly class AnomalyTracker
{
    private CorrelationStorageInterface $storage;

    public function __construct(
        ?CorrelationStorageInterface $storage = null,
        public int $slidingWindowSeconds = 300,
        public int $threshold = 12,
    ) {
        if ($this->slidingWindowSeconds < 1) {
            throw new \InvalidArgumentException('Sliding window must be at least 1 second.');
        }

        if ($this->threshold < 1) {
            throw new \InvalidArgumentException('Threshold must be at least 1.');
        }

        $this->storage = $storage ?? new InMemoryStorage();
    }

    /**
     * Records a security event for an identity (IP address, session ID, username).
     */
    public function track(string $identity, CorrelationEvent $event, ?int $customScore = null): CorrelationResult
    {
        $score = $customScore ?? $event->defaultScore();
        $accumulated = $this->storage->record($identity, $score, $this->slidingWindowSeconds);

        return new CorrelationResult(
            identity: $identity,
            addedScore: $score,
            accumulatedScore: $accumulated,
            threshold: $this->threshold,
            isExceeded: $accumulated >= $this->threshold,
        );
    }

    /**
     * Tracks an inspection result score for a client identity.
     */
    public function trackInspection(string $identity, InspectionResult $result): CorrelationResult
    {
        $score = $result->score();
        $accumulated = $this->storage->record($identity, $score, $this->slidingWindowSeconds);

        return new CorrelationResult(
            identity: $identity,
            addedScore: $score,
            accumulatedScore: $accumulated,
            threshold: $this->threshold,
            isExceeded: $accumulated >= $this->threshold,
        );
    }

    /**
     * Checks if the accumulated anomaly score for an identity exceeds the threshold.
     */
    public function isBlocked(string $identity): bool
    {
        return $this->storage->getScore($identity, $this->slidingWindowSeconds) >= $this->threshold;
    }

    /**
     * Gets current accumulated score for an identity.
     */
    public function getScore(string $identity): int
    {
        return $this->storage->getScore($identity, $this->slidingWindowSeconds);
    }

    /**
     * Clears tracked events for an identity (e.g. after successful 2FA or administrator unban).
     */
    public function reset(string $identity): void
    {
        $this->storage->reset($identity);
    }

    public function getStorage(): CorrelationStorageInterface
    {
        return $this->storage;
    }
}
