<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Correlation;

/**
 * File-based sliding-window storage with file locking and bounded growth.
 * Suitable for standard PHP-FPM and web environments without requiring Redis/Memcached.
 *
 * There is one file per identity, so use a directory of its own. Every event expires with the window it was recorded for,
 * see purge(). Trackers with the same directory share the events of an identity: use one directory per tracker if they
 * should count on their own.
 *
 * A failing storage does not stop the request, but then repeated events are not (completely) counted and nobody is blocked
 * because of them: watch the error log, or use $onFailure.
 */
final readonly class FileStorage implements CorrelationStorageInterface
{
    private const int MAX_EVENTS = 1000;
    private const int MAX_FILE_BYTES = 262_144;
    private const int PURGE_EVERY_N_RECORDS = 100;

    /** @var (\Closure(): int)|null */
    private ?\Closure $timeProvider;

    /** @var \Closure(\RuntimeException): void */
    private \Closure $onFailure;

    /**
     * @param string                 $directory    absolute path to writable directory
     * @param (callable(): int)|null $timeProvider optional custom clock provider returning unix timestamp
     * @param (\Closure(\RuntimeException): void)|null $onFailure called if events cannot be read or written, null = PHP
     *                                                           error log; throw the exception to stop the request
     */
    public function __construct(
        private string $directory,
        ?callable $timeProvider = null,
        ?\Closure $onFailure = null,
    ) {
        if (!\is_dir($this->directory) && !@\mkdir($this->directory, 0700, true) && !\is_dir($this->directory)) {
            throw new \RuntimeException(\sprintf('Directory "%s" was not created', $this->directory));
        }

        $this->timeProvider = $timeProvider !== null ? $timeProvider(...) : null;
        $this->onFailure = $onFailure ?? self::logFailure(...);
    }

    #[\Override]
    public function record(string $key, int $score, int $ttlSeconds): int
    {
        // the client chooses the identities (e.g. every address of an IPv6 network), so the files of expired ones have to go
        if (\random_int(1, self::PURGE_EVERY_N_RECORDS) === 1) {
            $this->purge();
        }

        $path = $this->path($key);
        if (\is_link($path)) {
            $this->failed('the file is a symlink');

            return $score;
        }

        $handle = @\fopen($path, 'c+b');
        if ($handle === false) {
            $this->failed('the file could not be opened for writing');

            return $score;
        }

        try {
            if (!\flock($handle, \LOCK_EX)) {
                $this->failed('the file could not be locked');

                return $score;
            }

            $now = $this->now();
            $events = $this->readEvents($handle, $now, $ttlSeconds);
            $events[] = ['time' => $now, 'score' => $score, 'expires' => $now + $ttlSeconds];
            if (\count($events) > self::MAX_EVENTS) {
                $events = \array_slice($events, -self::MAX_EVENTS);
            }

            if (!self::writeEvents($handle, $events)) {
                $this->failed('the events could not be written');
            }
            // the modification time is the time when the last event expires, see purge()
            @\touch($path, \max($now + $ttlSeconds, ...\array_column($events, 'expires')));

            return self::total($events, $now, $ttlSeconds);
        } finally {
            \flock($handle, \LOCK_UN);
            \fclose($handle);
        }
    }

    #[\Override]
    public function getScore(string $key, int $ttlSeconds): int
    {
        $path = $this->path($key);
        if (\is_link($path)) {
            $this->failed('the file is a symlink');

            return 0;
        }
        if (!\is_file($path)) {
            // no events, unless the directory is gone
            if (!\is_dir($this->directory)) {
                $this->failed('the directory does not exist');
            }

            return 0;
        }

        $handle = @\fopen($path, 'rb');
        if ($handle === false) {
            \clearstatcache(true, $path);
            if (\is_file($path)) {
                // otherwise another process removed it in the meantime
                $this->failed('the file could not be opened for reading');
            }

            return 0;
        }

        try {
            if (!\flock($handle, \LOCK_SH)) {
                $this->failed('the file could not be locked');

                return 0;
            }

            $now = $this->now();

            return self::total($this->readEvents($handle, $now, $ttlSeconds), $now, $ttlSeconds);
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
     * Removes the files of all identities whose events are expired, record() does this for about every 100th event.
     *
     * @param int|null $ttlSeconds not used anymore: every event expires with the window it was recorded for
     *
     * @return int number of removed files
     */
    public function purge(?int $ttlSeconds = null): int
    {
        $directory = @\opendir($this->directory);
        if ($directory === false) {
            $this->failed('the directory could not be read');

            return 0;
        }

        $now = $this->now();
        $removed = 0;
        while (($name = \readdir($directory)) !== false) {
            if (\preg_match('/^corr_[0-9a-f]{64}\.json$/D', $name) !== 1) {
                continue;
            }

            $path = $this->directory . '/' . $name;
            $expires = \is_link($path) ? false : @\filemtime($path);
            if ($expires !== false && $expires <= $now && @\unlink($path)) {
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
     * All events which are not expired, also the ones of a longer window than $ttlSeconds.
     *
     * @param resource $handle
     *
     * @return list<array{time: int, score: int, expires: int}>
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
            $this->failed('the file is damaged, its events are lost');

            return [];
        }

        $active = [];
        foreach ($decoded as $entry) {
            if (\is_array($entry)
                && isset($entry['time'], $entry['score'])
                && \is_numeric($entry['time'])
                && \is_numeric($entry['score'])
            ) {
                $time = (int) $entry['time'];
                $score = (int) $entry['score'];
                // files of version 0.1.1 and older have no "expires"
                $expires = \is_numeric($entry['expires'] ?? null) ? (int) $entry['expires'] : $time + $ttlSeconds;
                if ($expires > $now) {
                    $active[] = ['time' => $time, 'score' => $score, 'expires' => $expires];
                }
            }
        }

        return $active;
    }

    /**
     * @param list<array{time: int, score: int, expires: int}> $events
     */
    private static function total(array $events, int $now, int $ttlSeconds): int
    {
        $total = 0;
        foreach ($events as $event) {
            if ($event['time'] > $now - $ttlSeconds) {
                $total += $event['score'];
            }
        }

        return $total;
    }

    /**
     * @param resource                                         $handle
     * @param list<array{time: int, score: int, expires: int}> $events
     */
    private static function writeEvents($handle, array $events): bool
    {
        $encoded = (string) \json_encode($events);

        return \ftruncate($handle, 0)
            && \rewind($handle)
            && @\fwrite($handle, $encoded) === \strlen($encoded)
            && \fflush($handle);
    }

    private function failed(string $reason): void
    {
        ($this->onFailure)(new \RuntimeException('The correlation storage does not work: ' . $reason . '.'));
    }

    private static function logFailure(\RuntimeException $e): void
    {
        \error_log('php-security: ' . $e->getMessage());
    }
}
