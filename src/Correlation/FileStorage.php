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
 * The number of files is only bounded by the number of identities in the window. If this can be very many (long windows, IPv6),
 * call purge() regularly from a cron job, so that a request does not have to remove all of them at once.
 *
 * A failing storage does not stop the request, but then repeated events are not (completely) counted and nobody is blocked
 * because of them: watch the error log, or use $onFailure.
 */
final readonly class FileStorage implements CorrelationStorageInterface
{
    private const int MAX_EVENTS = 1000;
    private const int MAX_FILE_BYTES = 262_144;
    private const int PURGE_EVERY_N_RECORDS = 100;
    private const int MAX_OPEN_ATTEMPTS = 10;

    /** @var (\Closure(): int)|null */
    private ?\Closure $timeProvider;

    /** @var \Closure(\RuntimeException): void */
    private \Closure $onFailure;

    /**
     * @param string                 $directory    absolute path to writable directory
     * @param (callable(): int)|null $timeProvider optional custom clock provider returning unix timestamp
     * @param (\Closure(\RuntimeException): void)|null $onFailure called if events cannot be read, written or removed, null =
     *                                                           PHP error log; throw the exception to stop the request.
     *                                                           Called at the end of a method, without a lock,
     *                                                           for every failure until it throws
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
        if ($score === 0) {
            return $this->getScore($key, $ttlSeconds);
        }

        $failures = [];
        $total = $this->store($this->path($key), $score, $ttlSeconds, $failures);
        // the client chooses the identities (e.g. every address of an IPv6 network), so the files of expired ones have to go
        if (\random_int(1, self::PURGE_EVERY_N_RECORDS) === 1) {
            $this->removeAllExpired($ttlSeconds, $failures);
        }
        $this->report($failures);

        return $total;
    }

    #[\Override]
    public function getScore(string $key, int $ttlSeconds): int
    {
        $failures = [];
        $total = 0;
        $handle = $this->open($this->path($key), 'rb', \LOCK_SH, $failures);
        if ($handle !== null) {
            $now = $this->now();
            $content = self::read($handle, $failures);
            \fclose($handle);
            $total = self::total(self::decode($content ?? '', $now, $ttlSeconds, $failures), $now, $ttlSeconds);
        }
        $this->report($failures);

        return $total;
    }

    #[\Override]
    public function reset(string $key): void
    {
        $failures = [];
        $path = $this->path($key);
        // with the lock: otherwise purge() could remove the file which record() creates after this
        $handle = $this->open($path, 'r+b', \LOCK_EX, $failures);
        if ($handle !== null) {
            if (!@\unlink($path)) {
                $failures[] = 'the file could not be removed';
            }
            \fclose($handle);
        }
        $this->report($failures);
    }

    /**
     * Removes the files of all identities whose events are expired, record() does this for about every 100th event.
     *
     * @param int $ttlSeconds length of the window for events without an own expiry (from version 0.1.1 and older)
     *
     * @return int number of removed files
     */
    public function purge(int $ttlSeconds): int
    {
        $failures = [];
        $removed = $this->removeAllExpired($ttlSeconds, $failures);
        $this->report($failures);

        return $removed;
    }

    /**
     * @param list<string> $failures
     */
    private function store(string $path, int $score, int $ttlSeconds, array &$failures): int
    {
        $handle = $this->open($path, 'c+b', \LOCK_EX, $failures);
        if ($handle === null) {
            return $score;
        }

        try {
            $previous = self::read($handle, $failures);
            if ($previous === null) {
                // do not replace events which could not be read
                return $score;
            }

            $now = $this->now();
            $events = self::add(
                self::decode($previous, $now, $ttlSeconds, $failures),
                ['time' => $now, 'score' => $score, 'expires' => self::expires($now, $ttlSeconds)],
            );
            if (!self::write($handle, (string) \json_encode($events), $previous)) {
                $failures[] = 'the events could not be written';
            }
            // only a hint, so that purge() does not have to read this file before its last event expires
            @\touch($path, \max(self::expires($now, $ttlSeconds), ...\array_column($events, 'expires')));

            return self::total($events, $now, $ttlSeconds);
        } finally {
            \fclose($handle);
        }
    }

    /**
     * @param list<string> $failures
     */
    private function removeAllExpired(int $ttlSeconds, array &$failures): int
    {
        $directory = @\opendir($this->directory);
        if ($directory === false) {
            $failures[] = 'the directory could not be read';

            return 0;
        }

        $now = $this->now();
        $removed = 0;
        while (($name = \readdir($directory)) !== false) {
            if (\preg_match('/^corr_[0-9a-f]{64}\.json$/D', $name) !== 1) {
                continue;
            }

            $path = $this->directory . '/' . $name;
            $modified = \is_link($path) ? false : @\filemtime($path);
            if ($modified !== false && $modified <= $now && self::removeExpired($path, $modified, $now, $ttlSeconds, $failures)) {
                ++$removed;
            }
        }
        \closedir($directory);

        return $removed;
    }

    /**
     * The events decide, not the modification time: it is also in the past while a new file is written.
     *
     * @param list<string> $failures
     */
    private static function removeExpired(string $path, int $modified, int $now, int $ttlSeconds, array &$failures): bool
    {
        // "+": on NFS, an exclusive lock needs a file which is open for writing
        $handle = @\fopen($path, 'r+b');
        if ($handle === false) {
            $usable = \is_readable($path) && \is_writable($path);
            \clearstatcache(true, $path);
            if (!$usable && \is_file($path) && !(\is_readable($path) && \is_writable($path))) {
                // otherwise another process removed or replaced it
                $failures[] = 'the file could not be opened';
            }

            return false;
        }

        try {
            // a file which is in use is not expired
            if (!\flock($handle, \LOCK_EX | \LOCK_NB) || !self::isCurrentFile($handle, $path)) {
                return false;
            }
            $content = self::read($handle, $failures);
            if ($content === null || ($content === '' && $modified > $now - $ttlSeconds)) {
                // empty = new: another process is about to lock it for its first event
                return false;
            }
            if (self::decode($content, $now, $ttlSeconds, $failures) !== []) {
                return false;
            }
            if (!@\unlink($path)) {
                $failures[] = 'the file could not be removed';

                return false;
            }

            return true;
        } finally {
            \fclose($handle);
        }
    }

    /**
     * @param \LOCK_SH|\LOCK_EX $lock
     * @param list<string>      $failures
     *
     * @return resource|null the locked file, null if there is none or after a failure
     */
    private function open(string $path, string $mode, int $lock, array &$failures)
    {
        $failure = '';
        for ($attempt = 0; $attempt < self::MAX_OPEN_ATTEMPTS; ++$attempt) {
            \clearstatcache(true, $path);
            if (\is_link($path)) {
                $failures[] = 'the file is a symlink';

                return null;
            }

            $handle = @\fopen($path, $mode);
            if ($handle === false) {
                $failure = 'the file could not be opened';
                \clearstatcache();
                if ($mode !== 'c+b' && \file_exists($path)) {
                    // maybe another process created it right now
                    continue;
                }
                // "/.": a directory which cannot be entered looks like one without the file
                if ($mode === 'c+b' || !\is_dir($this->directory . '/.')) {
                    $failures[] = $failure;
                }

                return null;
            }
            if (!\flock($handle, $lock)) {
                \fclose($handle);
                $failures[] = 'the file could not be locked';

                return null;
            }
            if (self::isCurrentFile($handle, $path)) {
                return $handle;
            }

            // removed while this process waited for the lock: events in it would be lost
            \fclose($handle);
            $failure = 'the file was removed again and again';
        }

        $failures[] = $failure;

        return null;
    }

    /**
     * @param resource $handle
     */
    private static function isCurrentFile($handle, string $path): bool
    {
        \clearstatcache(true, $path);
        $current = @\stat($path);
        $opened = \fstat($handle);

        return $current !== false && $opened !== false
            && $current['ino'] === $opened['ino'] && $current['dev'] === $opened['dev'];
    }

    private function now(): int
    {
        return $this->timeProvider !== null ? ($this->timeProvider)() : \time();
    }

    private function path(string $key): string
    {
        return $this->directory . '/corr_' . \hash('sha256', $key) . '.json';
    }

    private static function expires(int $time, int $ttlSeconds): int
    {
        // PHP_INT_MAX as window: the sum would be a float
        return $time > 0 && $ttlSeconds > \PHP_INT_MAX - $time ? \PHP_INT_MAX : $time + $ttlSeconds;
    }

    /**
     * @param resource     $handle
     * @param list<string> $failures
     */
    private static function read($handle, array &$failures): ?string
    {
        \rewind($handle);
        $content = @\stream_get_contents($handle, self::MAX_FILE_BYTES);
        $size = \fstat($handle)['size'] ?? null;
        if ($content === false || $size === null || \strlen($content) < \min($size, self::MAX_FILE_BYTES)) {
            $failures[] = 'the file could not be read';

            return null;
        }

        return $content;
    }

    /**
     * All events which are not expired, also the ones of a longer window than $ttlSeconds.
     *
     * @param list<string> $failures
     *
     * @return list<array{time: int, score: int, expires: int}>
     */
    private static function decode(string $content, int $now, int $ttlSeconds, array &$failures): array
    {
        if ($content === '') {
            return [];
        }

        /** @var mixed $decoded */
        $decoded = \json_decode($content, true);
        if (!\is_array($decoded)) {
            $failures[] = 'the file is damaged, events can be lost';
            $decoded = self::recover($content);
        }

        $active = [];
        $part = 0;
        $previousTime = \PHP_INT_MIN;
        foreach ($decoded as $entry) {
            if (\is_array($entry)
                && isset($entry['time'], $entry['score'])
                && \is_numeric($entry['time'])
                && \is_numeric($entry['score'])
            ) {
                $time = (int) $entry['time'];
                // files of version 0.1.1 and older have no "expires"
                $expires = \is_numeric($entry['expires'] ?? null) ? (int) $entry['expires'] : self::expires($time, $ttlSeconds);
                if ($time < $previousTime) {
                    ++$part;
                }
                $previousTime = $time;
                if ($expires > $now) {
                    $id = $time . ' ' . $expires;
                    $active[$part][$id] = [
                        'time' => $time,
                        'score' => self::sum($active[$part][$id]['score'] ?? 0, (int) $entry['score']),
                        'expires' => $expires,
                    ];
                }
            } else {
                ++$part;
            }
        }

        // the time goes back where the old content of a half-written file starts (see recover()): the same events again
        $events = [];
        foreach ($active as $entries) {
            foreach ($entries as $id => $entry) {
                if (!isset($events[$id]) || $events[$id]['score'] < $entry['score']) {
                    $events[$id] = $entry;
                }
            }
        }

        return \array_values($events);
    }

    /**
     * If the process was killed while it wrote, the file starts with the new content and ends with the old one: every entry is
     * still there, some of them twice.
     *
     * @return list<array<mixed>|null> null = here is something else than an entry
     */
    private static function recover(string $content): array
    {
        \preg_match_all('/\{"time":\d{1,19},"score":-?\d{1,19}(?:,"expires":\d{1,19})?\}/', $content, $matches, \PREG_OFFSET_CAPTURE);
        $entries = [];
        $end = 0;
        foreach ($matches[0] as [$json, $offset]) {
            if ($offset !== $end + 1) {
                $entries[] = null;
            }
            $end = $offset + \strlen($json);
            /** @var mixed $entry */
            $entry = \json_decode($json, true);
            if (\is_array($entry)) {
                $entries[] = $entry;
            }
        }

        return $entries;
    }

    /**
     * Bounded without losing a score: events of the same second are one entry, and if there are still too many entries, the
     * ones of the same 2, 4, 8, ... seconds become one, which counts until the last of them expires.
     *
     * @param list<array{time: int, score: int, expires: int}> $events
     * @param array{time: int, score: int, expires: int}       $event
     *
     * @return non-empty-list<array{time: int, score: int, expires: int}>
     */
    private static function add(array $events, array $event): array
    {
        $events[] = $event;
        $merged = self::merge($events, 1);
        // half of the limit, so that this is not necessary for every event; the smaller periods are always a part of the larger
        // ones, so an entry does not move further and further if this happens again and again
        for ($seconds = 2; \count($events) > self::MAX_EVENTS && \count($merged) > self::MAX_EVENTS / 2; $seconds *= 2) {
            $merged = self::merge($events, $seconds);
        }

        return $merged;
    }

    /**
     * @param non-empty-list<array{time: int, score: int, expires: int}> $events
     * @param positive-int                                               $seconds
     *
     * @return non-empty-list<array{time: int, score: int, expires: int}>
     */
    private static function merge(array $events, int $seconds): array
    {
        $merged = [];
        foreach ($events as $event) {
            $id = \intdiv($event['time'], $seconds) . ' ' . \intdiv($event['expires'], $seconds);
            $existing = $merged[$id] ?? ['time' => $event['time'], 'score' => 0, 'expires' => $event['expires']];
            $merged[$id] = [
                'time' => \max($existing['time'], $event['time']),
                'score' => self::sum($existing['score'], $event['score']),
                'expires' => \max($existing['expires'], $event['expires']),
            ];
        }

        return \array_values($merged);
    }

    private static function sum(int $a, int $b): int
    {
        // a very high score, e.g. for a ban: the sum would be a float
        return $b > 0 && $a > \PHP_INT_MAX - $b ? \PHP_INT_MAX : $a + $b;
    }

    /**
     * @param list<array{time: int, score: int, expires: int}> $events
     */
    private static function total(array $events, int $now, int $ttlSeconds): int
    {
        $total = 0;
        foreach ($events as $event) {
            if ($event['time'] > $now - $ttlSeconds) {
                $total = self::sum($total, $event['score']);
            }
        }

        return $total;
    }

    /**
     * The file is never empty in between: without space on the disk, or if the process is killed, its events would be lost.
     *
     * @param resource $handle
     */
    private static function write($handle, string $content, string $previous): bool
    {
        // JSON may end with spaces, so the file is also valid before it is cut
        if (self::overwrite($handle, \str_pad($content, \strlen($previous))) && \ftruncate($handle, \strlen($content))) {
            return true;
        }

        // needs no additional space
        self::overwrite($handle, $previous);
        \ftruncate($handle, \strlen($previous));

        return false;
    }

    /**
     * @param resource $handle
     */
    private static function overwrite($handle, string $content): bool
    {
        return \rewind($handle) && @\fwrite($handle, $content) === \strlen($content) && \fflush($handle);
    }

    /**
     * @param list<string> $failures
     */
    private function report(array $failures): void
    {
        foreach (\array_unique($failures) as $failure) {
            ($this->onFailure)(new \RuntimeException('The correlation storage does not work: ' . $failure . '.'));
        }
    }

    private static function logFailure(\RuntimeException $e): void
    {
        \error_log('php-security: ' . $e->getMessage());
    }
}
