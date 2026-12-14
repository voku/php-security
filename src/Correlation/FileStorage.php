<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Correlation;

/**
 * File-based sliding-window storage with file locking and bounded growth.
 * Suitable for standard PHP-FPM and web environments without requiring Redis/Memcached.
 *
 * There is one file per identity, so use a directory of its own and one window length per directory:
 * files which were not written for the length of the window are removed, see purge().
 */
final readonly class FileStorage implements CorrelationStorageInterface
{
    private const int MAX_EVENTS = 1000;
    private const int MAX_FILE_BYTES = 262_144;
    private const int PURGE_EVERY_N_RECORDS = 100;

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
        // the client chooses the identities (e.g. every address of an IPv6 network), so the files of expired ones have to go
        if (\random_int(1, self::PURGE_EVERY_N_RECORDS) === 1) {
            $this->purge($ttlSeconds);
        }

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
            // purge() compares with the clock of the storage, which can be a custom one
            @\touch($path, $now);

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

    /**
     * Removes the files of all identities without an event in the window, record() does this for about every 100th event.
     *
     * @return int number of removed files
     */
    public function purge(int $ttlSeconds): int
    {
        $directory = @\opendir($this->directory);
        if ($directory === false) {
            return 0;
        }

        $cutoff = $this->now() - $ttlSeconds;
        $removed = 0;
        while (($name = \readdir($directory)) !== false) {
            if (\preg_match('/^corr_[0-9a-f]{64}\.json$/D', $name) !== 1) {
                continue;
            }

            $path = $this->directory . '/' . $name;
            $modified = \is_link($path) ? false : @\filemtime($path);
            if ($modified !== false && $modified <= $cutoff && @\unlink($path)) {
                ++$removed;
            }
        }
        \closedir($directory);

        return $removed;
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
