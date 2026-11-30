<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Correlation;

/**
 * File-based sliding-window storage with file locking and bounded growth.
 * Suitable for standard PHP-FPM and web environments without requiring Redis/Memcached.
 */
final readonly class FileStorage implements CorrelationStorageInterface
{
    private const int MAX_EVENTS = 1000;
    private const int MAX_FILE_BYTES = 262_144;

    /** @var (\Closure(): int)|null */
    private ?\Closure $timeProvider;

    /**
     * @param string                 $directory    absolute path to writable directory
     * @param (callable(): int)|null $timeProvider optional custom clock provider returning unix timestamp
     */
    public function __construct(
        private string $directory,
        ?callable $timeProvider = null,
    ) {
        if (!\is_dir($this->directory) && !@\mkdir($this->directory, 0700, true) && !\is_dir($this->directory)) {
            throw new \RuntimeException(\sprintf('Directory "%s" was not created', $this->directory));
        }

        $this->timeProvider = $timeProvider !== null ? $timeProvider(...) : null;
    }

    #[\Override]
    public function record(string $key, int $score, int $ttlSeconds): int
    {
        $path = $this->path($key);
        if (\is_link($path)) {
            return $score;
        }

        $handle = @\fopen($path, 'c+b');
        if ($handle === false) {
            return $score;
        }

        try {
            if (!\flock($handle, \LOCK_EX)) {
                return $score;
            }

            $now = $this->now();
            $events = $this->readEvents($handle, $now, $ttlSeconds);
            $events[] = ['time' => $now, 'score' => $score];
            if (\count($events) > self::MAX_EVENTS) {
                $events = \array_slice($events, -self::MAX_EVENTS);
            }

            $this->writeEvents($handle, $events);

            $total = 0;
            foreach ($events as $entry) {
                $total += $entry['score'];
            }

            return $total;
        } finally {
            \flock($handle, \LOCK_UN);
            \fclose($handle);
        }
    }

    #[\Override]
    public function getScore(string $key, int $ttlSeconds): int
    {
        $path = $this->path($key);
        if (\is_link($path) || !\is_file($path)) {
            return 0;
        }

        $handle = @\fopen($path, 'rb');
        if ($handle === false) {
            return 0;
        }

        try {
            if (!\flock($handle, \LOCK_SH)) {
                return 0;
            }

            $events = $this->readEvents($handle, $this->now(), $ttlSeconds);
            $total = 0;
            foreach ($events as $entry) {
                $total += $entry['score'];
            }

            return $total;
        } finally {
            \flock($handle, \LOCK_UN);
            \fclose($handle);
        }
    }

    #[\Override]
    public function reset(string $key): void
    {
        $path = $this->path($key);
        if (\is_file($path) && !\is_link($path)) {
            @\unlink($path);
        }
    }

    private function now(): int
    {
        return $this->timeProvider !== null ? ($this->timeProvider)() : \time();
    }

    private function path(string $key): string
    {
        return $this->directory . '/corr_' . \hash('sha256', $key) . '.json';
    }

    /**
     * @param resource $handle
     *
     * @return list<array{time: int, score: int}>
     */
    private function readEvents($handle, int $now, int $ttlSeconds): array
    {
        \rewind($handle);
        $content = (string) \stream_get_contents($handle, self::MAX_FILE_BYTES);
        if ($content === '') {
            return [];
        }

        /** @var mixed $decoded */
        $decoded = \json_decode($content, true);
        if (!\is_array($decoded)) {
            return [];
        }

        $cutoff = $now - $ttlSeconds;
        $active = [];
        foreach ($decoded as $entry) {
            if (\is_array($entry)
                && isset($entry['time'], $entry['score'])
                && \is_numeric($entry['time'])
                && \is_numeric($entry['score'])
            ) {
                $time = (int) $entry['time'];
                $score = (int) $entry['score'];
                if ($time > $cutoff) {
                    $active[] = ['time' => $time, 'score' => $score];
                }
            }
        }

        return $active;
    }

    /**
     * @param resource                           $handle
     * @param list<array{time: int, score: int}> $events
     */
    private function writeEvents($handle, array $events): void
    {
        \ftruncate($handle, 0);
        \rewind($handle);
        $encoded = (string) \json_encode($events);
        \fwrite($handle, $encoded);
        \fflush($handle);
    }
}
