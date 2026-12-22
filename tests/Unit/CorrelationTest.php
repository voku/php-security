<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Tests\Unit;

use PHPUnit\Framework\TestCase;
use voku\PhpSecurity\Correlation\AnomalyTracker;
use voku\PhpSecurity\Correlation\CorrelatingPolicy;
use voku\PhpSecurity\Correlation\CorrelationEvent;
use voku\PhpSecurity\Correlation\FileStorage;
use voku\PhpSecurity\Correlation\InMemoryStorage;
use voku\PhpSecurity\Detection\Confidence;
use voku\PhpSecurity\Detection\Finding;
use voku\PhpSecurity\Detection\InputLocation;
use voku\PhpSecurity\Detection\InputSource;
use voku\PhpSecurity\Detection\InspectionResult;
use voku\PhpSecurity\Detection\Severity;
use voku\PhpSecurity\Network\IpAddress;
use voku\PhpSecurity\Policy\Decision;
use voku\PhpSecurity\Policy\Policy;
use voku\PhpSecurity\Report\ReportContext;

final class CorrelationTest extends TestCase
{
    private string $tempDir = '';

    protected function setUp(): void
    {
        $this->tempDir = \sys_get_temp_dir() . '/php-security-corr-' . \bin2hex(\random_bytes(8));
    }

    protected function tearDown(): void
    {
        if (\is_dir($this->tempDir)) {
            $files = \glob($this->tempDir . '/*');
            if ($files !== false) {
                foreach ($files as $file) {
                    @\unlink($file);
                }
            }
            @\rmdir($this->tempDir);
        }
    }

    public function testCorrelationEventsScores(): void
    {
        self::assertSame(4, CorrelationEvent::Anomaly->defaultScore());
        self::assertSame(4, CorrelationEvent::AuthFailure->defaultScore());
        self::assertSame(6, CorrelationEvent::AuthorizationViolation->defaultScore());
        self::assertSame(5, CorrelationEvent::RateLimitExceeded->defaultScore());
        self::assertSame(3, CorrelationEvent::SuspiciousProbe->defaultScore());
    }

    public function testAnomalyTrackerValidation(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Sliding window must be at least 1 second.');

        new AnomalyTracker(slidingWindowSeconds: 0);
    }

    public function testAnomalyTrackerThresholdValidation(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Threshold must be at least 1.');

        new AnomalyTracker(threshold: 0);
    }

    public function testBehavioralAnomalyAccumulation(): void
    {
        $tracker = new AnomalyTracker(threshold: 10, slidingWindowSeconds: 60);
        $ip = '198.51.100.42';

        self::assertFalse($tracker->isBlocked($ip));
        self::assertSame(0, $tracker->getScore($ip));

        // Event 1: Auth failure (score 4)
        $r1 = $tracker->track($ip, CorrelationEvent::AuthFailure);
        self::assertSame(4, $r1->addedScore);
        self::assertSame(4, $r1->accumulatedScore);
        self::assertFalse($r1->isExceeded);
        self::assertFalse($tracker->isBlocked($ip));

        // Event 2: Suspicious probe (score 3 -> total 7)
        $r2 = $tracker->track($ip, CorrelationEvent::SuspiciousProbe);
        self::assertSame(7, $r2->accumulatedScore);
        self::assertFalse($r2->isExceeded);

        // Event 3: Auth failure again (score 4 -> total 11 >= 10 threshold)
        $r3 = $tracker->track($ip, CorrelationEvent::AuthFailure);
        self::assertSame(11, $r3->accumulatedScore);
        self::assertTrue($r3->isExceeded);
        self::assertTrue($tracker->isBlocked($ip));

        // Reset clears identity
        $tracker->reset($ip);
        self::assertSame(0, $tracker->getScore($ip));
        self::assertFalse($tracker->isBlocked($ip));
    }

    public function testTrackInspectionResult(): void
    {
        $tracker = new AnomalyTracker(threshold: 8);
        $ip = '203.0.113.1';

        $finding = new Finding('RULE-1', new InputLocation(InputSource::Body, ['q']), Severity::Medium, Confidence::Heuristic);
        $result = new InspectionResult([$finding]);

        $r = $tracker->trackInspection($ip, $result);
        self::assertSame(Severity::Medium->weight(), $r->addedScore);
        self::assertSame(Severity::Medium->weight(), $tracker->getScore($ip));
    }

    public function testFileStorage(): void
    {
        $storage = new FileStorage($this->tempDir);
        $key = 'user@example.com';

        self::assertSame(0, $storage->getScore($key, 60));

        $score = $storage->record($key, 5, 60);
        self::assertSame(5, $score);
        self::assertSame(5, $storage->getScore($key, 60));

        $score2 = $storage->record($key, 3, 60);
        self::assertSame(8, $score2);

        $storage->reset($key);
        self::assertSame(0, $storage->getScore($key, 60));
    }

    public function testFileStorageCorruptAndExpired(): void
    {
        $storage = new FileStorage($this->tempDir, onFailure: static function (): void {
        });
        $key = 'corrupted-user';
        $path = $this->tempDir . '/corr_' . \hash('sha256', $key) . '.json';

        // Non-existent key
        self::assertSame(0, $storage->getScore('not-there', 60));

        // Corrupted JSON content
        \file_put_contents($path, 'invalid json content');
        self::assertSame(0, $storage->getScore($key, 60));

        // Non-array JSON content
        \file_put_contents($path, '"plain string"');
        self::assertSame(0, $storage->getScore($key, 60));

        // Expired events in file
        \file_put_contents($path, \json_encode([['time' => \time() - 100, 'score' => 10]]));
        self::assertSame(0, $storage->getScore($key, 60));
    }

    public function testFileStorageRemovesTheFilesOfExpiredIdentities(): void
    {
        $time = 5000;
        $storage = new FileStorage($this->tempDir, static function () use (&$time): int {
            return $time;
        });
        $path = fn (string $key): string => $this->tempDir . '/corr_' . \hash('sha256', $key) . '.json';

        $storage->record('expired', 5, 60);
        // before the other one expires: about every 100th record() also cleans up
        $time += 30;
        $storage->record('active', 5, 60);
        $time += 30;
        \file_put_contents($this->tempDir . '/other.json', '[]');
        \touch($this->tempDir . '/other.json', 1);

        self::assertSame(1, $storage->purge(60));
        self::assertFileDoesNotExist($path('expired'));
        self::assertFileExists($this->tempDir . '/other.json', 'only the files of the storage are removed');
        self::assertSame(5, $storage->getScore('active', 60));

        // without a call of purge(): a new identity with every event must not leave a file behind forever
        for ($i = 0; $i < 2000; ++$i) {
            $storage->record('2001:db8::' . \dechex($i), 1, 60);
            $time += 61;
        }
        self::assertLessThan(1500, \count((array) \glob($this->tempDir . '/corr_*.json')));

        // the age of a file is measured with the clock of the storage
        $time = 5000;
        $storage = new FileStorage($this->tempDir, static function () use (&$time): int {
            return $time;
        });
        $storage->record('custom clock', 5, 60);
        $time = 5059;
        self::assertSame(0, $storage->purge(60));
        self::assertSame(5, $storage->getScore('custom clock', 60));
        $time = 5060;
        self::assertSame(1, $storage->purge(60));
    }

    public function testCorrelatingPolicyWithSlidingWindow(): void
    {
        $tracker = new AnomalyTracker(threshold: 15);
        $policy = CorrelatingPolicy::create($tracker, singleRequestThreshold: 8);

        $ip = '192.0.2.99';
        $context = new ReportContext(clientIp: IpAddress::tryParse($ip));

        // Single mild finding (severity Low = weight 2)
        $mildFinding = new Finding('TEST-001', new InputLocation(InputSource::Query, ['q']), Severity::Low, Confidence::Heuristic);
        $mildResult = new InspectionResult([$mildFinding]);

        // Request 1: Score 2 -> Allowed/Report (below single threshold 8 and accumulated 2 < 15)
        $decision1 = $policy->decideWithContext($mildResult, $context);
        self::assertSame(Decision::Report, $decision1);

        // Request 2 & 3: Adding custom events
        $tracker->track($ip, CorrelationEvent::AuthorizationViolation); // +6 -> total 8
        self::assertSame(Decision::Report, $policy->decideWithContext($mildResult, $context)); // +2 -> total 10

        // Request 4: Adding another violation (+6 -> total 16 >= 15)
        $tracker->track($ip, CorrelationEvent::AuthorizationViolation);
        self::assertSame(Decision::Block, $policy->decideWithContext($mildResult, $context));
    }

    public function testCorrelatingPolicyWithFixedIdentity(): void
    {
        $tracker = new AnomalyTracker(threshold: 6);
        $identity = 'session-token-abc';
        $policy = new CorrelatingPolicy($tracker, Policy::enforce(threshold: 10), $identity);

        self::assertSame($tracker, $policy->getTracker());
        self::assertInstanceOf(InMemoryStorage::class, $tracker->getStorage());

        $finding = new Finding('TEST-002', new InputLocation(InputSource::Query, ['q']), Severity::High, Confidence::Heuristic); // weight 4
        $result = new InspectionResult([$finding]);

        // Request 1: score 4 (below threshold 6)
        self::assertSame(Decision::Report, $policy->decide($result));

        // Request 2: score 4 + 4 = 8 (exceeds threshold 6 -> Blocked!)
        self::assertSame(Decision::Block, $policy->decide($result));
    }

    public function testCorrelatingPolicyInnerPolicyBlock(): void
    {
        $tracker = new AnomalyTracker();
        $policy = CorrelatingPolicy::create($tracker, singleRequestThreshold: 2, identity: 'fixed-client');

        $criticalFinding = new Finding('TEST-003', new InputLocation(InputSource::Query, ['q']), Severity::Critical, Confidence::Deterministic);
        $result = new InspectionResult([$criticalFinding]); // weight 5 >= 2

        self::assertSame(Decision::Block, $policy->decide($result));
        self::assertSame(5, $tracker->getScore('fixed-client'));

        $contextPolicy = CorrelatingPolicy::create($tracker, singleRequestThreshold: 2);
        $ip = '192.0.2.50';
        self::assertSame(Decision::Block, $contextPolicy->decideWithContext($result, new ReportContext(clientIp: IpAddress::tryParse($ip))));
        self::assertSame(5, $tracker->getScore($ip));
    }

    public function testCorrelatingPolicyExcludesReportOnlyRulesWhenInnerPolicyBlocks(): void
    {
        $tracker = new AnomalyTracker(threshold: 10);
        $policy = new CorrelatingPolicy(
            $tracker,
            Policy::enforce(threshold: 4, reportOnlyRuleIds: ['REPORT-ONLY']),
            reportOnlyRuleIds: ['REPORT-ONLY'],
        );

        $enforcedFinding = new Finding('ENFORCED-001', new InputLocation(InputSource::Query, ['a']), Severity::High, Confidence::Heuristic);
        $reportOnlyFinding = new Finding('REPORT-ONLY', new InputLocation(InputSource::Query, ['b']), Severity::Critical, Confidence::Heuristic);
        $result = new InspectionResult([$enforcedFinding, $reportOnlyFinding]);

        $ip = '192.0.2.51';
        self::assertSame(Decision::Block, $policy->decideWithContext($result, new ReportContext(clientIp: IpAddress::tryParse($ip))));
        self::assertSame(4, $tracker->getScore($ip));
    }

    public function testInMemoryStorageExpiration(): void
    {
        $time = 1000;
        $storage = new InMemoryStorage(static function () use (&$time): int {
            return $time;
        });

        $storage->record('test-key', 5, 10);

        self::assertSame(5, $storage->getScore('test-key', 10));
        self::assertSame(0, $storage->getScore('missing-key', 10));

        $time = 1015; // 15 seconds later -> expired
        self::assertSame(0, $storage->getScore('test-key', 10));
    }

    public function testInMemoryStorageKeepsALimitedNumberOfIdentities(): void
    {
        $storage = new InMemoryStorage(static fn (): int => 1000);

        $storage->record('first', 5, 60);
        $storage->record('second', 5, 60);
        self::assertSame(7, $storage->record('first', 2, 60));

        // a long-running worker which sees a new identity with every request
        for ($i = 0; $i < 9_999; ++$i) {
            $storage->record('2001:db8::' . \dechex($i), 1, 60);
        }

        self::assertSame(0, $storage->getScore('second', 60), 'the identity which was not recorded for the longest time is dropped');
        self::assertSame(7, $storage->getScore('first', 60));
        self::assertSame(1, $storage->getScore('2001:db8::0', 60));
    }

    public function testFileStorageKeepsTheEventsOfALongerWindow(): void
    {
        $time = 5000;
        $storage = new FileStorage($this->tempDir, static function () use (&$time): int {
            return $time;
        });
        $long = new AnomalyTracker($storage, slidingWindowSeconds: 3600, threshold: 12);
        $short = new AnomalyTracker($storage, slidingWindowSeconds: 60, threshold: 12);

        $long->track('attacker', CorrelationEvent::AuthFailure, 12);
        $time += 61;

        // other identities: every 100th event on average removes the expired files
        for ($i = 0; $i < 2000; ++$i) {
            $short->track('other' . $i % 5, CorrelationEvent::AuthFailure);
        }
        self::assertSame(0, $storage->purge(60));
        self::assertTrue($long->isBlocked('attacker'));

        // the same identity: the short window does not count the old event, but keeps it
        self::assertSame(1, $short->track('attacker', CorrelationEvent::AuthFailure, 1)->accumulatedScore);
        $time += 60;
        self::assertSame(12, $long->getScore('attacker'));

        $time = 5000 + 3600;
        self::assertSame(0, $long->getScore('attacker'));
        self::assertSame(6, $storage->purge(60));
    }

    public function testFileStoragePurgeLooksAtTheEventsAndNotOnlyAtTheTimestamp(): void
    {
        $storage = new FileStorage($this->tempDir);
        $path = fn (string $key): string => $this->tempDir . '/corr_' . \hash('sha256', $key) . '.json';

        // the timestamp of the expiry was not written, e.g. because the process was killed
        $storage->record('interrupted', 5, 60);
        \touch($path('interrupted'), \time() - 1);
        // an older version, which is still running, wrote the file
        \file_put_contents($path('old'), \json_encode([['time' => \time() - 10, 'score' => 5]]));
        \touch($path('old'), \time() - 10);
        // another process created the file and is about to write its first event
        $handle = \fopen($path('new'), 'c+b');
        self::assertIsResource($handle);
        \flock($handle, \LOCK_EX);
        \touch($path('new'), \time() - 1);

        self::assertSame(0, $storage->purge(60));
        self::assertSame(5, $storage->getScore('interrupted', 60));
        self::assertSame(5, $storage->getScore('old', 60));
        self::assertFileExists($path('new'));

        \fclose($handle);
        self::assertSame(0, $storage->purge(60), 'created, but not locked yet');
        \touch($path('new'), \time() - 60);
        self::assertSame(1, $storage->purge(60));
    }

    public function testFileStorageReportsADirectoryWithoutAccess(): void
    {
        $failures = new \ArrayObject();
        $storage = new FileStorage($this->tempDir, onFailure: static function (\RuntimeException $e) use ($failures): void {
            $failures->append($e->getMessage());
        });
        $storage->record('client', 5, 60);

        \chmod($this->tempDir, 0600);
        try {
            if (@\stat($this->tempDir . '/.') !== false) {
                self::markTestSkipped('Permissions are not enforced, e.g. for root.');
            }
            self::assertSame(0, $storage->getScore('client', 60));
            self::assertCount(1, $failures);
        } finally {
            \chmod($this->tempDir, 0700);
        }
        self::assertSame(5, $storage->getScore('client', 60));
    }

    public function testFileStorageDoesNotReplaceEventsWhichItCannotRead(): void
    {
        $failures = new \ArrayObject();
        $storage = new FileStorage($this->tempDir, onFailure: static function (\RuntimeException $e) use ($failures): void {
            $failures->append($e->getMessage());
        });

        // PHP opens a directory for reading, but reading from it fails
        $path = $this->tempDir . '/corr_' . \hash('sha256', 'client') . '.json';
        \mkdir($path);
        try {
            self::assertSame(0, $storage->getScore('client', 60));
            self::assertCount(1, $failures);
        } finally {
            \rmdir($path);
        }
    }

    public function testFileStorageReadsFilesWithoutExpiry(): void
    {
        $storage = new FileStorage($this->tempDir);
        \file_put_contents(
            $this->tempDir . '/corr_' . \hash('sha256', 'old') . '.json',
            \json_encode([['time' => \time() - 100, 'score' => 3], ['time' => \time() - 10, 'score' => 5]]),
        );

        self::assertSame(5, $storage->getScore('old', 60));
        self::assertSame(6, $storage->record('old', 1, 60));
    }

    public function testFileStorageReportsFailures(): void
    {
        /** @var \ArrayObject<int, string> $failures */
        $failures = new \ArrayObject();
        $storage = new FileStorage($this->tempDir, onFailure: static function (\RuntimeException $e) use ($failures): void {
            $failures->append($e->getMessage());
        });
        $path = fn (string $key): string => $this->tempDir . '/corr_' . \hash('sha256', $key) . '.json';

        $storage->record('works', 5, 60);
        $storage->getScore('works', 60);
        $storage->getScore('unknown', 60);
        self::assertCount(0, $failures);

        \symlink('/dev/null', $path('link'));
        $storage->record('link', 5, 60);
        $storage->getScore('link', 60);
        // a directory cannot be opened for writing, also not by root
        \mkdir($path('directory'));
        $storage->record('directory', 5, 60);
        \rmdir($path('directory'));
        // the last one: about every 100th record() also cleans up, and would report this file again
        \file_put_contents($path('damaged'), '[{"time":');
        $storage->getScore('damaged', 60);
        self::assertCount(4, $failures);

        $this->tearDown();
        $failures->exchangeArray([]);
        // the request goes on
        self::assertSame(5, $storage->record('works', 5, 60));
        self::assertSame(0, $storage->getScore('works', 60));
        self::assertGreaterThanOrEqual(2, \count($failures));
        self::assertStringNotContainsString($this->tempDir, \implode(' ', $failures->getArrayCopy()));
    }

    public function testFileStorageLogsFailuresByDefaultAndCanStopTheRequest(): void
    {
        $storage = new FileStorage($this->tempDir);
        $strict = new FileStorage($this->tempDir, onFailure: static fn (\RuntimeException $e) => throw $e);
        \rmdir($this->tempDir);

        $log = $this->tempDir . '.log';
        $before = (string) \ini_set('error_log', $log);
        try {
            $storage->record('client', 5, 60);
            self::assertStringContainsString('php-security: The correlation storage does not work', (string) \file_get_contents($log));
        } finally {
            \ini_set('error_log', $before);
            @\unlink($log);
        }

        $this->expectException(\RuntimeException::class);
        $strict->record('client', 5, 60);
    }

    public function testFileStorageKeepsTheEventsIfTheDiskIsFull(): void
    {
        $write = new \ReflectionMethod(FileStorage::class, 'write');
        \stream_wrapper_register('full-disk', FullDiskStream::class);
        try {
            // longer than before: there is no space for the rest
            FullDiskStream::$content = '[{"old":1}]';
            FullDiskStream::$space = 11;
            $handle = \fopen('full-disk://file', 'c+b');
            self::assertIsResource($handle);
            self::assertFalse($write->invoke(null, $handle, '[{"new":1},{"new":2}]', '[{"old":1}]'));
            self::assertSame('[{"old":1}]', FullDiskStream::$content);

            // not longer: needs no space
            self::assertTrue($write->invoke(null, $handle, '[1]', '[{"old":1}]'));
            self::assertSame('[1]', FullDiskStream::$content);
            self::assertNotContains('', FullDiskStream::$history, 'never empty in between');
            foreach (FullDiskStream::$history as $content) {
                self::assertStringStartsWith('[', $content);
            }
            self::assertContains('[1]        ', FullDiskStream::$history, 'valid JSON before it is cut');
            \fclose($handle);
        } finally {
            \stream_wrapper_unregister('full-disk');
        }
    }

    public function testFileStorageRepairsADamagedFileBeforeItReportsIt(): void
    {
        $storage = new FileStorage($this->tempDir, onFailure: static fn (\RuntimeException $e) => throw $e);
        $path = fn (string $key): string => $this->tempDir . '/corr_' . \hash('sha256', $key) . '.json';
        $thrown = 0;

        \file_put_contents($path('client'), '[{"time":');
        try {
            $storage->record('client', 5, 60);
        } catch (\RuntimeException) {
            ++$thrown;
        }
        self::assertSame(5, $storage->getScore('client', 60));

        // the damaged file does not keep the others from being removed
        foreach (['damaged', 'expired 1', 'expired 2'] as $key) {
            \file_put_contents($path($key), $key === 'damaged' ? '[{"time":' : '[{"time":1,"score":1,"expires":2}]');
            \touch($path($key), 2);
        }
        try {
            $storage->purge(60);
        } catch (\RuntimeException) {
            ++$thrown;
        }
        self::assertSame(2, $thrown);
        self::assertCount(1, (array) \glob($this->tempDir . '/corr_*.json'));
        self::assertSame(0, $storage->purge(60));
    }

    public function testFileStorageRecoversAHalfWrittenFile(): void
    {
        $failures = new \ArrayObject();
        $storage = new FileStorage($this->tempDir, static fn (): int => 1000, static function (\RuntimeException $e) use ($failures): void {
            $failures->append($e->getMessage());
        });
        $entry = static fn (int $time, int $score): array => ['time' => $time, 'score' => $score, 'expires' => $time + 300];
        $old = (string) \json_encode([$entry(600, 1), $entry(601, 1), $entry(900, 10), $entry(901, 20), $entry(902, 30)]);
        $new = (string) \json_encode([$entry(900, 10), $entry(901, 20), $entry(902, 35)]);
        $path = $this->tempDir . '/corr_' . \hash('sha256', 'client') . '.json';

        // killed after 80 of the new bytes: 900 and 901 are there twice
        \file_put_contents($path, \substr($new, 0, 80) . \substr($old, 80));
        self::assertNull(\json_decode((string) \file_get_contents($path)));
        self::assertSame(60, $storage->getScore('client', 300));
        self::assertSame(65, $storage->record('client', 5, 300));
        self::assertCount(2, $failures);

        // repaired
        self::assertSame(65, $storage->getScore('client', 300));
        self::assertCount(2, $failures);

        // valid JSON, because it was cut between two entries
        $entries = [$entry(900, 10), $entry(901, 20), $entry(600, 1), $entry(900, 10), $entry(901, 20), $entry(902, 30)];
        \file_put_contents($path, (string) \json_encode($entries));
        self::assertSame(60, $storage->getScore('client', 300));

        // version 0.2.0 and older: one entry for every event, also in the same second
        \file_put_contents($path, (string) \json_encode([$entry(900, 5), $entry(900, 5), $entry(901, 5)]));
        self::assertSame(15, $storage->getScore('client', 300));
        \file_put_contents($path, \json_encode([$entry(900, 5), $entry(900, 5), $entry(901, 5)]) . 'x');
        self::assertSame(15, $storage->getScore('client', 300));
    }

    public function testFileStorageForgetsOldEventsOfABusyClient(): void
    {
        // without files, because this needs many events: every 10 seconds for 2.5 days, with a window of one day
        $add = new \ReflectionMethod(FileStorage::class, 'add');
        $window = 86_400;
        $events = [];
        $time = 1_000_000;
        for ($i = 0; $i < 21_600; ++$i) {
            $time += 10;
            if (($events[0]['expires'] ?? $time + 1) <= $time) {
                $events = \array_values(\array_filter($events, static fn (array $event): bool => $event['expires'] > $time));
            }
            /** @var non-empty-list<array{time: int, score: int, expires: int}> $events */
            $events = $add->invoke(null, $events, ['time' => $time, 'score' => 1, 'expires' => $time + $window]);
        }

        self::assertLessThanOrEqual(1000, \count($events));
        self::assertEqualsWithDelta(8640, \array_sum(\array_column($events, 'score')), 100);
    }

    public function testFileStorageWithAVeryHighScore(): void
    {
        $storage = new FileStorage($this->tempDir);
        $storage->record('client', \PHP_INT_MAX, 60);
        self::assertSame(\PHP_INT_MAX, $storage->record('client', \PHP_INT_MAX, 120));
        self::assertSame(\PHP_INT_MAX, $storage->getScore('client', 60));
    }

    public function testFileStorageReportsFailuresWithoutALock(): void
    {
        $path = $this->tempDir . '/corr_' . \hash('sha256', 'client') . '.json';
        /** @var \ArrayObject<int, bool> $locks */
        $locks = new \ArrayObject();
        $storage = new FileStorage($this->tempDir, onFailure: static function () use ($path, $locks): void {
            $handle = \fopen($path, 'rb');
            $locks->append($handle !== false && \flock($handle, \LOCK_EX | \LOCK_NB));
        });

        \file_put_contents($path, '[{"time":');
        $storage->getScore('client', 60);
        $storage->record('client', 5, 60);
        self::assertSame([true, true], $locks->getArrayCopy());
    }

    public function testFileStorageDoesNotLoseScoresAtTheLimitOfEntries(): void
    {
        $time = 5000;
        $storage = new FileStorage($this->tempDir, static function () use (&$time): int {
            return $time;
        });
        $path = fn (string $key): string => $this->tempDir . '/corr_' . \hash('sha256', $key) . '.json';

        // events without a score do not push out others, and do not need a file
        $storage->record('client', 50, 3600);
        for ($i = 0; $i < 1100; ++$i) {
            $storage->record('client', 0, 3600);
        }
        self::assertSame(50, $storage->getScore('client', 3600));
        self::assertSame(0, $storage->record('clean', 0, 3600));
        self::assertFileDoesNotExist($path('clean'));

        // the same second
        for ($i = 0; $i < 1100; ++$i) {
            $storage->record('fast', 1, 3600);
        }
        self::assertSame(1100, $storage->getScore('fast', 3600));

        // every second
        for ($i = 0; $i < 2500; ++$i, ++$time) {
            $total = $storage->record('slow', 1, 3600);
        }
        self::assertSame(2500, $total ?? 0);
        self::assertLessThan(100_000, \filesize($path('slow')));
        // half of the events are expired; merged ones count a little longer
        $time += 3600 - 1250;
        self::assertEqualsWithDelta(1250, $storage->getScore('slow', 3600), 10);
        $time += 1250;
        self::assertSame(0, $storage->getScore('slow', 3600));
    }

    public function testFileStorageWithAWindowWithoutEnd(): void
    {
        $storage = new FileStorage($this->tempDir);
        self::assertSame(5, $storage->record('client', 5, \PHP_INT_MAX));
        self::assertSame(10, $storage->record('client', 5, \PHP_INT_MAX));
        self::assertSame(0, $storage->purge(60));
        self::assertSame(10, $storage->getScore('client', \PHP_INT_MAX));
    }

    public function testFileStorageResetWaitsForTheLock(): void
    {
        $storage = new FileStorage($this->tempDir);
        $storage->record('client', 5, 60);
        $path = $this->tempDir . '/corr_' . \hash('sha256', 'client') . '.json';

        $code = '$h = fopen($argv[1], "rb"); flock($h, LOCK_EX); echo "locked\n"; usleep(300000); clearstatcache(); echo (int) is_file($argv[1]);';
        $process = \proc_open([\PHP_BINARY, '-r', $code, $path], [1 => ['pipe', 'w']], $pipes);
        self::assertIsResource($process);
        self::assertSame("locked\n", \fgets($pipes[1]));

        $storage->reset('client');
        self::assertSame('1', \stream_get_contents($pipes[1]), 'not removed while another process has the lock');
        self::assertFileDoesNotExist($path);
        \proc_close($process);
    }
}
