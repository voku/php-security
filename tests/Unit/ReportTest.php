<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\EventDispatcher\EventDispatcherInterface;
use Psr\Log\AbstractLogger;
use voku\PhpSecurity\Detection\IncompleteReason;
use voku\PhpSecurity\Detection\InputSource;
use voku\PhpSecurity\Detection\InspectionResult;
use voku\PhpSecurity\Detection\IntrusionDetector;
use voku\PhpSecurity\Network\IpAddress;
use voku\PhpSecurity\Output\FileLineWriter;
use voku\PhpSecurity\Output\LineWriter;
use voku\PhpSecurity\Output\WriteFailed;
use voku\PhpSecurity\Policy\Decision;
use voku\PhpSecurity\Policy\DecisionPolicy;
use voku\PhpSecurity\Policy\Policy;
use voku\PhpSecurity\Report\CallbackReporter;
use voku\PhpSecurity\Report\EventDispatcherReporter;
use voku\PhpSecurity\Report\FilteredReporter;
use voku\PhpSecurity\Report\JsonLinesReporter;
use voku\PhpSecurity\Report\PsrLogReporter;
use voku\PhpSecurity\Report\ReportContext;
use voku\PhpSecurity\Report\Reporter;
use voku\PhpSecurity\Report\SecurityReport;
use voku\PhpSecurity\Request\RequestInput;
use voku\PhpSecurity\SecurityMonitor;

final class ReportTest extends TestCase
{
    public function testSchema(): void
    {
        $report = SecurityReport::create(
            new InspectionResult(
                IntrusionDetector::defaults()->inspect(['q' => "1 or 1=1 \0"], InputSource::Query)->findings,
                [IncompleteReason::MaxDepth],
                ['XSS-001'],
            ),
            Decision::Block,
            new ReportContext(IpAddress::tryParse('192.0.2.1'), 'req-1', ['route' => 'search']),
            new \DateTimeImmutable('2026-07-01 12:00:00.5', new \DateTimeZone('Europe/Berlin')),
        );
        $data = $report->toArray();

        self::assertMatchesRegularExpression('/^[0-9a-f]{32}$/D', $data['id']);
        unset($data['id']);
        // a change in here needs a new SCHEMA_VERSION, unless it only adds fields
        self::assertSame([
            'schema_version' => 1,
            'event' => 'security.inspection',
            'time' => '2026-07-01T10:00:00.500Z',
            'decision' => 'block',
            'preview_decision' => null,
            'inspection_status' => 'failed',
            'score' => 9,
            'rule_ids' => ['INPUT-001', 'SQL-001'],
            'findings' => [
                ['rule_id' => 'INPUT-001', 'location' => 'query.q', 'severity' => 'critical', 'confidence' => 'deterministic'],
                ['rule_id' => 'SQL-001', 'location' => 'query.q', 'severity' => 'high', 'confidence' => 'heuristic'],
            ],
            'findings_total' => 2,
            'incomplete_reasons' => ['max_depth'],
            'failed_rule_ids' => ['XSS-001'],
            'request_id' => 'req-1',
            'client_ip' => '192.0.2.1',
            'attributes' => ['route' => 'search'],
        ], $data);
    }

    public function testIdsAreUnique(): void
    {
        self::assertNotSame($this->report()->id, $this->report()->id);
    }

    public function testFindingsAreBounded(): void
    {
        $report = SecurityReport::create(IntrusionDetector::defaults()->inspect(\array_fill(0, 50, "\0")), Decision::Report);

        self::assertCount(20, $report->toArray()['findings']);
        self::assertSame(50, $report->toArray()['findings_total']);
    }

    /**
     * @param \Closure(MemoryWriter): Reporter $factory
     */
    #[DataProvider('provideReporters')]
    public function testReportersNeverOutputInputValues(\Closure $factory): void
    {
        $result = IntrusionDetector::defaults()->inspect([
            'token' => "SECRET-VALUE' or 1=1",
            "SECRET-KEY' or 1=1" => 'x',
            "field\nname\u{2028}" => "\0SECRET",
        ], InputSource::Body);
        $writer = new MemoryWriter();

        $factory($writer)->report(SecurityReport::create($result, Decision::Report, new ReportContext(requestId: "bad\nrequest-id")));

        self::assertCount(1, $writer->lines);
        self::assertStringContainsString('SQL-001', $writer->lines[0]);
        self::assertStringContainsString('body.field?name', $writer->lines[0]);
        self::assertStringNotContainsString('SECRET', $writer->lines[0]);
        self::assertStringNotContainsString('request-id', $writer->lines[0]);
        self::assertStringNotContainsString('\n', $writer->lines[0]);
        self::assertDoesNotMatchRegularExpression('/[^\x20-\x7E]/', $writer->lines[0]);
    }

    /**
     * @return iterable<string, array{\Closure(MemoryWriter): Reporter}>
     */
    public static function provideReporters(): iterable
    {
        yield 'PSR-3' => [static fn (MemoryWriter $writer): Reporter => new PsrLogReporter(new MemoryReportLogger($writer))];
        yield 'JSON lines' => [static fn (MemoryWriter $writer): Reporter => new JsonLinesReporter($writer)];
        yield 'json_encode()' => [static fn (MemoryWriter $writer): Reporter => new CallbackReporter(
            static fn (SecurityReport $report) => $writer->write(\json_encode($report, \JSON_THROW_ON_ERROR)),
        )];
    }

    public function testPsrLogLevels(): void
    {
        $logger = new MemoryReportLogger(new MemoryWriter());
        $reporter = new PsrLogReporter($logger);
        $reporter->report($this->report());
        $reporter->report($this->report(Decision::Block));
        (new PsrLogReporter($logger, reportLevel: 'debug', blockLevel: 'alert'))->report($this->report(Decision::Block));

        self::assertSame(['notice', 'warning', 'alert'], $logger->levels);
    }

    public function testEventDispatcher(): void
    {
        $dispatcher = new class implements EventDispatcherInterface {
            /** @var list<object> */
            public array $events = [];

            public function dispatch(object $event): object
            {
                return $this->events[] = $event;
            }
        };
        $report = $this->report();
        (new EventDispatcherReporter($dispatcher))->report($report);

        self::assertSame([$report], $dispatcher->events);
    }

    public function testJsonLinesFile(): void
    {
        $file = \sys_get_temp_dir() . '/php-security-' . \bin2hex(\random_bytes(8)) . '.jsonl';
        $reporter = new JsonLinesReporter(new FileLineWriter($file));

        try {
            $reporter->report($this->report());
            $reporter->report(SecurityReport::create(
                new InspectionResult([]),
                Decision::Report,
                new ReportContext(attributes: ['user' => "line\nbreak \u{2028} \xFF"]),
            ));
            $lines = \file($file, \FILE_IGNORE_NEW_LINES);
        } finally {
            @\unlink($file);
        }

        self::assertIsArray($lines);
        self::assertCount(2, $lines);
        self::assertStringContainsString('"attributes":{}', $lines[0]);
        self::assertStringContainsString('"request_id":null', $lines[0]);
        self::assertStringContainsString('"user":"line\nbreak \u2028 \ufffd"', $lines[1]);
    }

    public function testJsonLinesMapper(): void
    {
        $writer = new MemoryWriter();
        (new JsonLinesReporter($writer, static fn (SecurityReport $report): array => ['event.action' => $report->decision->value]))->report($this->report());

        self::assertSame(['{"event.action":"report"}'], $writer->lines);
    }

    public function testFilteredReporter(): void
    {
        $writer = new MemoryWriter();
        $reporter = FilteredReporter::blockedOnly(new JsonLinesReporter($writer));
        $reporter->report($this->report());
        $reporter->report($this->report(Decision::Block));

        self::assertCount(1, $writer->lines);
        self::assertStringContainsString('"decision":"block"', $writer->lines[0]);
    }

    public function testMonitorReportsOnlyWhatThePolicyWants(): void
    {
        $seen = [];
        $monitor = SecurityMonitor::detectOnly([new CallbackReporter(static function (SecurityReport $report) use (&$seen): void {
            $seen[] = $report;
        })]);

        $clean = $monitor->inspectRequest(new RequestInput([[InputSource::Query, ['q' => 'hello']]]));
        $attack = $monitor->inspectRequest(new RequestInput([[InputSource::Query, ['q' => '1 or 1=1']]]), new ReportContext(requestId: 'r1'));

        self::assertSame(Decision::Allow, $clean->decision);
        self::assertSame(Decision::Report, $attack->decision);
        self::assertSame('r1', $attack->context->requestId);
        self::assertSame([$attack], $seen);
    }

    public function testCustomPolicy(): void
    {
        $policy = new class implements DecisionPolicy {
            public function decide(InspectionResult $result): Decision
            {
                return $result->hasRule('SQL-001') ? Decision::Block : Decision::Allow;
            }
        };
        $monitor = new SecurityMonitor(IntrusionDetector::defaults(), $policy);

        self::assertTrue($monitor->handle(IntrusionDetector::defaults()->inspect('1 or 1=1'))->isBlocked());
        self::assertFalse($monitor->handle(IntrusionDetector::defaults()->inspect("\0"))->isBlocked());
    }

    public function testBrokenReporterDoesNotAffectOthersOrTheDecision(): void
    {
        $writer = new MemoryWriter();
        $broken = new CallbackReporter(static fn () => throw new WriteFailed('disk full'));
        $failures = [];
        $monitor = new SecurityMonitor(
            IntrusionDetector::defaults(),
            Policy::enforce(),
            [$broken, new JsonLinesReporter($writer)],
            static function (\Throwable $e, Reporter $reporter) use (&$failures): void {
                $failures[] = [$e->getMessage(), $reporter];
            },
        );

        self::assertTrue($monitor->handle(IntrusionDetector::defaults()->inspect("\0"))->isBlocked());
        self::assertSame([['disk full', $broken]], $failures);
        self::assertCount(1, $writer->lines);
    }

    public function testBrokenReporterIsNotSilentByDefault(): void
    {
        $file = (string) \tempnam(\sys_get_temp_dir(), 'php-security-');
        $errorLog = \ini_set('error_log', $file);

        try {
            SecurityMonitor::detectOnly([new CallbackReporter(static fn () => throw new \RuntimeException('https://user:SECRET@example.com'))])
                ->handle(IntrusionDetector::defaults()->inspect("\0"));
            $log = (string) \file_get_contents($file);
        } finally {
            \ini_set('error_log', (string) $errorLog);
            \unlink($file);
        }

        self::assertStringContainsString('CallbackReporter failed with RuntimeException', $log);
        self::assertStringNotContainsString('SECRET', $log);
    }

    public function testCoreDoesNotDependOnIntegrations(): void
    {
        $files = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator(__DIR__ . '/../../src', \FilesystemIterator::SKIP_DOTS));
        $checked = 0;
        foreach ($files as $file) {
            self::assertInstanceOf(\SplFileInfo::class, $file);
            if (\preg_match('~/src/(?:Integration|Cli)/~', $file->getPathname()) === 1) {
                continue;
            }
            self::assertStringNotContainsStringIgnoringCase('fail2ban', (string) \file_get_contents($file->getPathname()), $file->getPathname());
            ++$checked;
        }

        self::assertGreaterThan(30, $checked);
    }

    private function report(Decision $decision = Decision::Report): SecurityReport
    {
        return SecurityReport::create(IntrusionDetector::defaults()->inspect("\0"), $decision);
    }
}

final class MemoryWriter implements LineWriter
{
    /** @var list<string> */
    public array $lines = [];

    public function write(string $line): void
    {
        $this->lines[] = $line;
    }
}

final class MemoryReportLogger extends AbstractLogger
{
    /** @var list<mixed> */
    public array $levels = [];

    public function __construct(private readonly MemoryWriter $writer)
    {
    }

    public function log($level, string|\Stringable $message, array $context = []): void
    {
        $this->levels[] = $level;
        $this->writer->write(\json_encode([$message, $context], \JSON_THROW_ON_ERROR));
    }
}
