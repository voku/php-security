<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Tests\Unit;

use PHPUnit\Framework\TestCase;
use voku\PhpSecurity\Cli\Application;
use voku\PhpSecurity\Detection\InputSource;
use voku\PhpSecurity\Output\FileLineWriter;
use voku\PhpSecurity\Report\JsonLinesReporter;
use voku\PhpSecurity\Request\RequestInput;
use voku\PhpSecurity\SecurityLevel;
use voku\PhpSecurity\SecurityProfile;

final class LevelAdviceTest extends TestCase
{
    private string $file;

    #[\Override]
    protected function setUp(): void
    {
        $this->file = \sys_get_temp_dir() . '/php-security-advice-' . \bin2hex(\random_bytes(8)) . '.jsonl';
    }

    #[\Override]
    protected function tearDown(): void
    {
        if (\is_file($this->file)) {
            \unlink($this->file);
        }
    }

    public function testAdviceIsWhatTheLevelsDecide(): void
    {
        $inputs = [
            new RequestInput([[InputSource::Query, ['q' => 'hello']]]),
            new RequestInput([[InputSource::Query, ['q' => '<script>alert(1)</script>']]]),
            new RequestInput([[InputSource::Query, ['q' => '{{7*7}}', 'r' => "abc\u{202E}def"]]]),
            new RequestInput([[InputSource::Body, ['a' => "' or 1=1", 'b' => '../../etc/passwd']]]),
            new RequestInput([[InputSource::Cookie, ['c' => "a\0b"]]]),
            new RequestInput([[InputSource::Query, ['q' => "abc\u{202E}def"]]]),
            new RequestInput([[InputSource::Query, ['host' => 'example.com; cat /etc/passwd']]]),
            new RequestInput([[InputSource::Header, ['X-Forwarded-Host' => '<script>alert(1)</script>']]]),
            new RequestInput([[InputSource::Header, ['User-Agent' => '<script>alert(1)</script>']]]),
            new RequestInput([[InputSource::Body, ['a' => ['b' => 'x']]]], hasUnparsedBody: true),
            new RequestInput([[InputSource::Body, ['items' => ['a.b' => ['x y' => '../../etc/passwd']]]]]),
            new RequestInput([[InputSource::Body, [\str_repeat('k', 60) . '<script>alert(1)</script>' => 1]]]),
        ];

        $recorder = SecurityProfile::observe()
            ->withPreview(SecurityLevel::Max)
            ->withReporters([new JsonLinesReporter(new FileLineWriter($this->file))])
            ->buildMonitor();
        $expected = \array_fill(0, \count(SecurityLevel::cases()), 0);
        foreach ($inputs as $input) {
            $recorder->inspectRequest($input);
            foreach (SecurityLevel::cases() as $level) {
                $expected[$level->value] += (int) SecurityProfile::level($level)->buildMonitor()->inspectRequest($input)->isBlocked();
            }
        }
        // otherwise the test would not show anything
        self::assertSame(0, $expected[SecurityLevel::Observe->value]);
        self::assertSame(\count($inputs) - 1, $expected[SecurityLevel::Max->value]);
        self::assertSame(\array_unique($expected), $expected);

        [$exitCode, $output] = self::runCli(['level:advise', '--reports=' . $this->file]);

        self::assertSame(0, $exitCode, $output);
        self::assertStringContainsString(\sprintf(
            "Reports read: %d (blocked when recorded: 0, blocked by their preview: %d)\nLines skipped: 0\n",
            \count($inputs) - 1,
            $expected[SecurityLevel::Max->value],
        ), $output);
        foreach (SecurityLevel::cases() as $level) {
            self::assertStringContainsString(
                \sprintf("  %-9s %d\n", \strtolower($level->name), $expected[$level->value]),
                $output,
            );
        }
        self::assertStringNotContainsString('would block', \explode('Reports which a level would block:', $output)[1]);
        self::assertStringNotContainsString('more findings', $output);
    }

    public function testWhatALevelWouldBlockInAddition(): void
    {
        $profile = SecurityProfile::standard()
            ->withPreview(SecurityLevel::Max)
            ->withReporters([new JsonLinesReporter(new FileLineWriter($this->file))]);
        $monitor = $profile->buildMonitor();
        // blocked at the Standard level: is not listed again
        $monitor->inspectRequest(new RequestInput([[InputSource::Query, ['id' => "1' or 1=1 -- ", 'q' => '<script>alert(1)</script>']]]));
        // not blocked at the Standard level
        $monitor->inspectRequest(new RequestInput([[InputSource::Query, ['q' => '{{7*7}}']]]));
        $monitor->inspectRequest(new RequestInput([[InputSource::Query, ['q' => '{{8*8}}']]]));
        $monitor->inspectRequest(new RequestInput([[InputSource::Header, ['X-Forwarded-Host' => '../../etc/passwd']]]));
        $monitor->inspectRequest(new RequestInput([[InputSource::Body, ['a' => 'x']]], hasUnparsedBody: true));
        // more findings than a report lists
        $monitor->inspectRequest(new RequestInput([[InputSource::Body, ['f' => \array_fill(0, 30, '{{7*7}}')]]]));

        [$exitCode, $output] = self::runCli(['level:advise', '--level=strict', '--reports=' . $this->file]);

        self::assertSame(0, $exitCode, $output);
        self::assertStringContainsString('Reports read: 6 (blocked when recorded: 1, blocked by their preview: 6)', $output);
        self::assertStringContainsString("  standard  1\n  strict    6\n", $output);
        self::assertStringContainsString('The level "strict" would block 5 reports which were not blocked when recorded.', $output);
        self::assertStringContainsString("       2  SSTI-001     query.q\n", $output);
        self::assertStringContainsString("       1  PATH-001     header.X-Forwarded-Host\n", $output);
        self::assertStringContainsString("       1  incomplete:  unparsed_body\n", $output);
        // 20 findings of the last report are known, 20 lines are listed
        self::assertStringContainsString("       1  SSTI-001     body.f.16\n  ... and 3 more\n", $output);
        self::assertStringNotContainsString('query.id', $output);
        self::assertStringContainsString('1 reports have more findings than a report lists', $output);
    }

    public function testLinesWhichAreNotReportsAreSkipped(): void
    {
        $report = [
            'schema_version' => 1,
            'event' => 'security.inspection',
            'decision' => 'report',
            'findings' => [
                ['rule_id' => "X\e[31m\nY", 'location' => "query.a\tb\u{202E}.c", 'severity' => 'critical', 'confidence' => 'heuristic'],
                ['rule_id' => 'SQL-001', 'location' => 'query.' . \str_repeat('x', 1000), 'severity' => 'critical'],
            ],
            'incomplete_reasons' => [],
            'failed_rule_ids' => ['SQL-001', 'UNKNOWN-001'],
        ];
        $lines = [
            \json_encode($report),
            '',
            'no json',
            '[]',
            '"security.inspection"',
            \json_encode(['schema_version' => 2] + $report),
            \json_encode(['event' => 'other'] + $report),
            \json_encode(['findings' => 'x'] + $report),
            \json_encode(['findings' => ['x']] + $report),
            \json_encode(['findings' => [['rule_id' => '', 'location' => 'query.q', 'severity' => 'low']]] + $report),
            \json_encode(['findings' => [['rule_id' => 'A', 'location' => 'other.q', 'severity' => 'low']]] + $report),
            \json_encode(['findings' => [['rule_id' => 'A', 'location' => ['query'], 'severity' => 'low']]] + $report),
            \json_encode(['findings' => [['rule_id' => 'A', 'location' => 'query.q', 'severity' => 'huge']]] + $report),
            \json_encode(['incomplete_reasons' => ['other']] + $report),
            \json_encode(['incomplete_reasons' => [1]] + $report),
            \json_encode(['failed_rule_ids' => ['']] + $report),
            \json_encode(['failed_rule_ids' => [['SQL-001']]] + $report),
            \json_encode(['x' => \str_repeat('x', 1_100_000)] + $report),
            // a too long line whose end looks like a report, and one of two pieces which is cut exactly at its end
            \str_repeat('x', 1_048_575) . \json_encode($report),
            \str_repeat('x', 2 * 1_048_575),
            \json_encode(['findings' => []] + $report),
        ];
        \file_put_contents($this->file, \implode("\n", $lines) . "\n");

        [$exitCode, $output] = self::runCli(['level:advise', '--reports=' . $this->file, '--level=4']);

        self::assertSame(0, $exitCode, $output);
        // the first and the last line
        self::assertStringContainsString('Reports read: 2 (blocked when recorded: 0, blocked by their preview: 0)', $output);
        // a too long line counts once
        self::assertStringContainsString('Lines skipped: ' . (\count($lines) - 3) . "\n", $output);
        // a rule which no level has does not count, a failed rule of the level does
        self::assertStringContainsString("  standard  2\n", $output);
        self::assertStringContainsString("       1  SQL-001      query." . \str_repeat('x', 381) . "\n", $output);
        self::assertStringContainsString("       2  failed rule: SQL-001\n", $output);
        self::assertStringContainsString('2 reports have a failed rule, and a report does not say in which field', $output);
        self::assertStringNotContainsString('UNKNOWN-001', $output);
        self::assertStringNotContainsString("X\e", $output);
        self::assertDoesNotMatchRegularExpression('/[^\x20-\x7E\n]/', $output);
    }

    public function testWrongUsage(): void
    {
        self::assertSame([2, "Error: Please add --reports=FILE.\n"], self::runCli(['level:advise']));
        self::assertSame([1, "Error: The reports file could not be read.\n"], self::runCli(['level:advise', '--reports=' . $this->file]));
        self::assertSame([1, "Error: The reports file could not be read.\n"], self::runCli(['level:advise', '--reports=' . \sys_get_temp_dir()]));
        \touch($this->file);
        [$exitCode, $output] = self::runCli(['level:advise', '--reports=' . $this->file, '--level=5']);
        self::assertSame(2, $exitCode);
        self::assertStringContainsString('Unknown security level "5"', $output);
        self::assertSame(2, self::runCli(['level:advise', '--reports=' . $this->file, '--print'])[0]);
        [$exitCode, $output] = self::runCli(['level:advise', '--reports=' . $this->file]);
        self::assertSame(0, $exitCode);
        self::assertStringContainsString("Reports read: 0 (blocked when recorded: 0, blocked by their preview: 0)\n", $output);
        self::assertStringContainsString('level:advise --reports=FILE [--level=LEVEL]', self::runCli(['--help'])[1]);
    }

    /**
     * @param list<string> $arguments
     *
     * @return array{int, string}
     */
    private static function runCli(array $arguments): array
    {
        $stream = \fopen('php://memory', 'w+b');
        self::assertIsResource($stream);
        $exitCode = (new Application($stream, $stream))->run($arguments);
        \rewind($stream);

        return [$exitCode, (string) \stream_get_contents($stream)];
    }
}
