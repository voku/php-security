<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Correlation;

/**
 * In-memory sliding-window storage.
 * Suitable for worker runtimes (FrankenPHP, RoadRunner, Swoole), CLI commands, and test suites.
 */
final class InMemoryStorage implements CorrelationStorageInterface
{
    /**
     * @var array<string, list<array{time: int, score: int}>>
     */
    private array $events = [];

    /**
     * @var (callable(): int)|null
     */
    private $timeProvider;

    /**
     * @param (callable(): int)|null $timeProvider optional custom clock provider returning unix timestamp
     */
    public function __construct(?callable $timeProvider = null)
    {
        $this->timeProvider = $timeProvider;
    }

    #[\Override]
    public function record(string $key, int $score, int $ttlSeconds): int
    {
        $now = $this->now();
        $this->cleanup($key, $now, $ttlSeconds);

        $this->events[$key][] = ['time' => $now, 'score' => $score];

        return $this->sum($key);
    }

    #[\Override]
    public function getScore(string $key, int $ttlSeconds): int
    {
        $this->cleanup($key, $this->now(), $ttlSeconds);

        return $this->sum($key);
    }

    #[\Override]
    public function reset(string $key): void
    {
        unset($this->events[$key]);
    }

    private function now(): int
    {
        return $this->timeProvider !== null ? ($this->timeProvider)() : \time();
    }

    private function cleanup(string $key, int $now, int $ttlSeconds): void
    {
        if (!isset($this->events[$key])) {
            return;
        }

        $cutoff = $now - $ttlSeconds;
        $active = [];
        foreach ($this->events[$key] as $entry) {
            if ($entry['time'] > $cutoff) {
                $active[] = $entry;
            }
        }

        if ($active === []) {
            unset($this->events[$key]);
        } else {
            $this->events[$key] = $active;
        }
    }

    private function sum(string $key): int
    {
        if (!isset($this->events[$key])) {
            return 0;
        }

        $total = 0;
        foreach ($this->events[$key] as $entry) {
            $total += $entry['score'];
        }

        return $total;
    }
}
