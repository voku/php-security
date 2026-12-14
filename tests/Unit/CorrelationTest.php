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
        $storage = new FileStorage($this->tempDir);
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
        $storage = new FileStorage($this->tempDir);
        $path = fn (string $key): string => $this->tempDir . '/corr_' . \hash('sha256', $key) . '.json';

        $storage->record('active', 5, 60);
        $storage->record('expired', 5, 60);
        \touch($path('expired'), \time() - 61);
        \file_put_contents($this->tempDir . '/other.json', '[]');
        \touch($this->tempDir . '/other.json', \time() - 61);

        self::assertSame(1, $storage->purge(60));
        self::assertFileDoesNotExist($path('expired'));
        self::assertFileExists($this->tempDir . '/other.json', 'only the files of the storage are removed');
        self::assertSame(5, $storage->getScore('active', 60));

        // without a call of purge(): a new identity with every event must not leave a file behind forever
        for ($i = 0; $i < 2000; ++$i) {
            $storage->record('2001:db8::' . \dechex($i), 1, 60);
            \touch($path('2001:db8::' . \dechex($i)), \time() - 61);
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
}
