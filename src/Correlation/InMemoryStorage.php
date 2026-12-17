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
     * A worker lives long and the client chooses the identities (e.g. every address of an IPv6 network),
     * so beyond this number the identity which was not recorded for the longest time is dropped.
     */
    private const int MAX_IDENTITIES = 10_000;

    /**
     * Score per identity and second (at most one entry per second of the window), the least recently recorded identity first.
     *
     * @var array<array-key, array<int, int>>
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

        $events = $this->events[$key] ?? [];
        $events[$now] = ($events[$now] ?? 0) + $score;
        // appended again, so that the first identity is the one which was not recorded for the longest time
        unset($this->events[$key]);
        $this->events[$key] = $events;
        if (\count($this->events) > self::MAX_IDENTITIES) {
            unset($this->events[\array_key_first($this->events)]);
        }

        return \array_sum($events);
    }

    #[\Override]
    public function getScore(string $key, int $ttlSeconds): int
    {
        $this->cleanup($key, $this->now(), $ttlSeconds);

        return \array_sum($this->events[$key] ?? []);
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
        $active = \array_filter($this->events[$key], static fn (int $time): bool => $time > $cutoff, \ARRAY_FILTER_USE_KEY);

        if ($active === []) {
            unset($this->events[$key]);
        } else {
            $this->events[$key] = $active;
        }
    }
}
