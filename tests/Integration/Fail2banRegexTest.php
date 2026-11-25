<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Tests\Integration;

use PHPUnit\Framework\TestCase;
use voku\PhpSecurity\Integration\Fail2ban\ConfigGenerator;
use voku\PhpSecurity\Integration\Fail2ban\Fail2banEvent;
use voku\PhpSecurity\Integration\Fail2ban\Fail2banLogger;
use voku\PhpSecurity\Integration\Fail2ban\JailConfig;
use voku\PhpSecurity\Network\IpAddress;
use voku\PhpSecurity\Output\FileLineWriter;

/**
 * Runs the real fail2ban-regex against the generated filter and lines of the real logger.
 */
final class Fail2banRegexTest extends TestCase
{
    private string $directory = '';

    protected function setUp(): void
    {
        if (self::execute(['fail2ban-regex', '--version'])[0] !== 0) {
            self::markTestSkipped('fail2ban-regex is not installed.');
        }

        $this->directory = \sys_get_temp_dir() . '/php-security-' . \bin2hex(\random_bytes(8));
        (new ConfigGenerator(new JailConfig(events: Fail2banEvent::cases())))->writeTo($this->directory);
    }

    public function testFixtures(): void
    {
        self::assertSame(6, $this->countMatches('fixtures/matching.log'));
        self::assertSame(0, $this->countMatches('fixtures/non-matching.log'));
    }

    public function testLoggerOutput(): void
    {
        $logger = new Fail2banLogger(new FileLineWriter($this->directory . '/real.log'));
        foreach (Fail2banEvent::cases() as $event) {
            $logger->report($event, IpAddress::tryParse('192.0.2.10'));
            $logger->report($event, IpAddress::tryParse('2001:db8::10'));
            $logger->report($event, IpAddress::tryParse('::ffff:192.0.2.11'));
        }

        self::assertSame(9, $this->countMatches('real.log'));
    }

    private function countMatches(string $log): int
    {
        [$exitCode, $output] = self::execute([
            'fail2ban-regex',
            $this->directory . '/' . $log,
            $this->directory . '/filter.d/php-security-auth.conf',
        ]);
        self::assertSame(1, \preg_match('/^Lines: \d+ lines, \d+ ignored, (\d+) matched/m', $output, $match), "exit {$exitCode}: {$output}");

        return (int) $match[1];
    }

    /**
     * @param non-empty-list<string> $command
     *
     * @return array{int, string}
     */
    private static function execute(array $command): array
    {
        $process = @\proc_open($command, [1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
        if ($process === false) {
            return [127, ''];
        }
        $output = (string) \stream_get_contents($pipes[1]);

        return [\proc_close($process), $output];
    }
}
