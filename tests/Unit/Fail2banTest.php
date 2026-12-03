<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Log\AbstractLogger;
use voku\PhpSecurity\Cli\Application;
use voku\PhpSecurity\Integration\Fail2ban\CheckResult;
use voku\PhpSecurity\Integration\Fail2ban\ConfigGenerator;
use voku\PhpSecurity\Integration\Fail2ban\Fail2banEvent;
use voku\PhpSecurity\Integration\Fail2ban\Fail2banLogger;
use voku\PhpSecurity\Integration\Fail2ban\JailConfig;
use voku\PhpSecurity\Integration\Fail2ban\ServerCheck;
use voku\PhpSecurity\Network\IpAddress;
use voku\PhpSecurity\Output\FileLineWriter;
use voku\PhpSecurity\Output\WriteFailed;

final class Fail2banTest extends TestCase
{
    private string $directory = '';

    protected function setUp(): void
    {
        $this->directory = \sys_get_temp_dir() . '/php-security-' . \bin2hex(\random_bytes(8));
        \mkdir($this->directory, 0700);
    }

    protected function tearDown(): void
    {
        self::remove($this->directory);
    }

    public function testLineFormat(): void
    {
        $logger = new Fail2banLogger(new FileLineWriter($this->directory . '/f.log'));
        $time = new \DateTimeImmutable('2026-07-01 12:00:00', new \DateTimeZone('Europe/Berlin'));

        self::assertTrue($logger->report(Fail2banEvent::AuthenticationFailure, IpAddress::tryParse('192.0.2.10'), $time));
        self::assertTrue($logger->report(Fail2banEvent::RateLimitExceeded, IpAddress::tryParse('2001:db8::10'), $time));
        self::assertSame(
            "2026-07-01T10:00:00+0000 php-security: event=auth_failure ip=192.0.2.10\n"
            . "2026-07-01T10:00:00+0000 php-security: event=rate_limit ip=2001:db8::10\n",
            \file_get_contents($this->directory . '/f.log'),
        );
    }

    public function testUnknownClientIsNotLogged(): void
    {
        $failureLogger = new MemoryLogger();
        $logger = new Fail2banLogger(new FileLineWriter($this->directory . '/f.log'), $failureLogger);

        self::assertFalse($logger->authenticationFailed(null));
        self::assertFileDoesNotExist($this->directory . '/f.log');
        self::assertSame(['warning'], $failureLogger->levels);
    }

    public function testWriteErrorsAreNotSilent(): void
    {
        $writer = new FileLineWriter($this->directory . '/missing/f.log');
        $ip = IpAddress::tryParse('192.0.2.10');
        $failureLogger = new MemoryLogger();

        self::assertFalse((new Fail2banLogger($writer, $failureLogger))->authenticationFailed($ip));
        self::assertSame(['critical'], $failureLogger->levels);

        $this->expectException(WriteFailed::class);
        (new Fail2banLogger($writer))->authenticationFailed($ip);
    }

    public function testSymlinkedLogIsRejected(): void
    {
        \symlink($this->directory . '/target', $this->directory . '/link.log');

        $this->expectException(WriteFailed::class);
        (new FileLineWriter($this->directory . '/link.log'))->write('x');
    }

    public function testFileLineWriterPathValidation(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('The log path must be absolute.');

        new FileLineWriter('relative/path.log');
    }

    public function testFileLineWriterNullByteInPathIsRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('The log path must be absolute.');

        new FileLineWriter($this->directory . "/file.log\0");
    }

    public function testFileLineWriterCarriageReturnIsRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('A log line must not contain line breaks.');

        (new FileLineWriter($this->directory . '/f.log'))->write("a\rb");
    }

    public function testFileLineWriterWritesValidLine(): void
    {
        $writer = new FileLineWriter($this->directory . '/f.log');
        $writer->write('single-line-payload');

        self::assertSame("single-line-payload\n", \file_get_contents($this->directory . '/f.log'));
    }

    public function testLineBreaksAreRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        (new FileLineWriter($this->directory . '/f.log'))->write("a\nb");
    }

    /**
     * @param \Closure(): JailConfig $create
     */
    #[DataProvider('provideInvalidConfig')]
    public function testConfigInjectionIsRejected(\Closure $create): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $create();
    }

    /**
     * @return iterable<string, array{\Closure(): JailConfig}>
     */
    public static function provideInvalidConfig(): iterable
    {
        yield 'section in name' => [static fn (): JailConfig => new JailConfig(name: "x]\n[sshd")];
        yield 'trailing line break in name' => [static fn (): JailConfig => new JailConfig(name: "x\n")];
        yield 'traversal in name' => [static fn (): JailConfig => new JailConfig(name: '../x')];
        yield 'name too long for iptables' => [static fn (): JailConfig => new JailConfig(name: \str_repeat('a', 25))];
        yield 'relative log' => [static fn (): JailConfig => new JailConfig(logPath: 'x.log')];
        yield 'log traversal' => [static fn (): JailConfig => new JailConfig(logPath: '/var/log/../x.log')];
        yield 'log glob' => [static fn (): JailConfig => new JailConfig(logPath: '/var/log/*.log')];
        yield 'log line break' => [static fn (): JailConfig => new JailConfig(logPath: "/var/log/x\nenabled = true")];
        yield 'log interpolation' => [static fn (): JailConfig => new JailConfig(logPath: '/var/log/%(x)s')];
        yield 'log shell' => [static fn (): JailConfig => new JailConfig(logPath: '/var/log/$(id)')];
        yield 'owner' => [static fn (): JailConfig => new JailConfig(logOwner: 'root; id')];
        yield 'port' => [static fn (): JailConfig => new JailConfig(ports: ['http', "80\naction = x"])];
        yield 'port number' => [static fn (): JailConfig => new JailConfig(ports: ['65536'])];
        yield 'ignore ip' => [static fn (): JailConfig => new JailConfig(ignoreIps: ["10.0.0.1\n[sshd]"])];
        yield 'max retry' => [static fn (): JailConfig => new JailConfig(maxRetry: 0)];
        yield 'ban time' => [static fn (): JailConfig => new JailConfig(banTime: -1)];
    }

    public function testJail(): void
    {
        $jail = (new ConfigGenerator(new JailConfig(ignoreIps: ['10.0.0.0/8', '2001:db8::1'])))->files()['jail.d/php-security-auth.local'];
        // PHP's parser does not support "#" comments
        $ini = \parse_ini_string((string) \preg_replace('/^#.*$/m', '', $jail), true, \INI_SCANNER_RAW);

        self::assertIsArray($ini);
        self::assertSame(['php-security-auth'], \array_keys($ini));
        self::assertIsArray($ini['php-security-auth']);
        self::assertSame('false', $ini['php-security-auth']['enabled']);
        self::assertSame('no', $ini['php-security-auth']['usedns']);
        self::assertSame('127.0.0.1/8 ::1 10.0.0.0/8 2001:db8::1', $ini['php-security-auth']['ignoreip']);
        self::assertStringNotContainsString('ignoreip', (new ConfigGenerator(new JailConfig()))->files()['jail.d/php-security-auth.local']);
    }

    public function testExistingFilesAreKept(): void
    {
        $generator = new ConfigGenerator(new JailConfig());
        $generator->writeTo($this->directory);
        \file_put_contents($this->directory . '/INSTALL.md', 'mine');

        try {
            $generator->writeTo($this->directory);
            self::fail('expected exception');
        } catch (\RuntimeException) {
            self::assertSame('mine', \file_get_contents($this->directory . '/INSTALL.md'));
        }

        $generator->writeTo($this->directory, overwrite: true);
        self::assertNotSame('mine', \file_get_contents($this->directory . '/INSTALL.md'));
    }

    public function testSymlinksAreNotFollowedOnOverwrite(): void
    {
        \file_put_contents($this->directory . '/target', 'mine');
        \mkdir($this->directory . '/out');
        \symlink($this->directory . '/target', $this->directory . '/out/INSTALL.md');

        try {
            (new ConfigGenerator(new JailConfig()))->writeTo($this->directory . '/out', overwrite: true);
            self::fail('expected exception');
        } catch (\RuntimeException) {
            self::assertSame('mine', \file_get_contents($this->directory . '/target'));
        }
    }

    public function testConfigGeneratorRefusesToWriteOverDirectory(): void
    {
        $dir = $this->directory . '/out-dir';
        \mkdir($dir, 0700);
        \mkdir($dir . '/INSTALL.md', 0700);

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Refusing to write through a symlink or over a directory:');

        (new ConfigGenerator(new JailConfig()))->writeTo($dir);
    }

    public function testServerCheck(): void
    {
        $log = $this->directory . '/log/f.log';
        $config = new JailConfig(logPath: $log, enabled: true);
        $check = new ServerCheck($config, $this->directory . '/etc');

        self::assertSame(['FAIL', 'FAIL', 'FAIL', 'FAIL', 'UNKNOWN'], self::statuses($check));

        \mkdir($this->directory . '/log', 0755);
        \touch($log);
        (new ConfigGenerator($config))->writeTo($this->directory . '/etc');
        self::assertSame(['PASS', 'PASS', 'PASS', 'PASS', 'UNKNOWN'], self::statuses($check));

        // an outdated filter does not match anymore, a tuned jail is fine
        \file_put_contents($this->directory . '/etc/filter.d/php-security-auth.conf', 'old');
        \file_put_contents($this->directory . '/etc/jail.d/php-security-auth.local', "[php-security-auth]\nenabled = false\n");
        \chmod($this->directory . '/log', 0777);
        self::assertSame(['PASS', 'FAIL', 'FAIL', 'WARN', 'FAIL'], self::statuses($check));
    }

    public function testServerCheckSymlinkLog(): void
    {
        $target = $this->directory . '/real.log';
        \touch($target);
        $link = $this->directory . '/symlink.log';
        \symlink($target, $link);

        $config = new JailConfig(logPath: $link);
        $check = new ServerCheck($config, $this->directory . '/etc');
        $results = $check->run();

        self::assertSame('FAIL', $results[0]->status->value);
        self::assertStringContainsString('is a symlink', $results[0]->message);
    }

    public function testServerCheckUnreadableFilter(): void
    {
        $log = $this->directory . '/log/f.log';
        $config = new JailConfig(logPath: $log);
        $etc = $this->directory . '/etc';
        (new ConfigGenerator($config))->writeTo($etc);

        $filterPath = $etc . '/filter.d/php-security-auth.conf';
        \chmod($filterPath, 0000);

        try {
            if (@\file_get_contents($filterPath) !== false) {
                self::markTestSkipped('chmod 0000 leaves the filter readable for this user (for example root).');
            }

            $check = new ServerCheck($config, $etc);
            $results = $check->run();
            self::assertSame('UNKNOWN', $results[2]->status->value);
            self::assertStringContainsString('not readable', $results[2]->message);
        } finally {
            \chmod($filterPath, 0644);
        }
    }

    /**
     * @param list<string> $arguments
     */
    #[DataProvider('provideCommands')]
    public function testCli(int $expectedExitCode, string $expectedOutput, array $arguments): void
    {
        [$exitCode, $output] = self::runCli($arguments);

        self::assertSame($expectedExitCode, $exitCode, $output);
        self::assertStringContainsString($expectedOutput, $output);
    }

    /**
     * @return iterable<string, array{int, string, list<string>}>
     */
    public static function provideCommands(): iterable
    {
        yield 'no command' => [0, 'Usage:', []];
        yield 'help' => [0, 'Usage:', ['--help']];
        yield 'unknown command' => [2, 'Unknown command', ['x']];
        yield 'unknown option' => [2, 'Unknown option', ['fail2ban:generate', '--x=1']];
        yield 'option of the other command' => [2, 'Unknown option', ['fail2ban:check', '--force']];
        yield 'missing value' => [2, 'needs a value', ['fail2ban:generate', '--name']];
        yield 'flag with value' => [2, 'does not take a value', ['fail2ban:generate', '--force=1']];
        yield 'missing directory' => [2, '--output-dir', ['fail2ban:generate']];
        yield 'invalid number' => [2, 'whole numbers', ['fail2ban:generate', '--print', '--max-retry=-1']];
        yield 'unknown event' => [2, 'Unknown event', ['fail2ban:generate', '--print', '--events=ids']];
        yield 'print' => [0, 'maxretry = 3', ['fail2ban:generate', '--print', '--max-retry=3']];
        yield 'print events' => [0, 'event=(?:auth_failure|abuse)', ['fail2ban:generate', '--print', '--events=auth_failure,abuse']];
        yield 'check' => [1, 'FAIL', ['fail2ban:check', '--log-path=/nonexistent/f.log', '--fail2ban-dir=/nonexistent']];
        yield 'benchmark default' => [0, 'Benchmark complete:', ['ids:benchmark']];
        yield 'benchmark with iterations' => [0, 'Benchmark complete: 16 inspections', ['ids:benchmark', '--iterations=2']];
        yield 'benchmark invalid iterations' => [2, 'must be a positive integer', ['ids:benchmark', '--iterations=0']];
        yield 'benchmark rejects fail2ban flag' => [2, 'Unknown option', ['ids:benchmark', '--enabled']];
        yield 'benchmark rejects fail2ban value' => [2, 'Unknown option', ['ids:benchmark', '--name=test']];
        yield 'benchmark rejects generate option' => [2, 'Unknown option', ['ids:benchmark', '--print']];
        yield 'benchmark rejects check option' => [2, 'Unknown option', ['ids:benchmark', '--fail2ban-dir=/tmp']];
    }

    public function testCliWritesFilesOnce(): void
    {
        $arguments = ['fail2ban:generate', '--output-dir=' . $this->directory . '/out'];

        self::assertSame(0, self::runCli($arguments)[0]);
        self::assertFileExists($this->directory . '/out/filter.d/php-security-auth.conf');
        self::assertSame(1, self::runCli($arguments)[0]);
        self::assertSame(0, self::runCli([...$arguments, '--force'])[0]);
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

    /**
     * @return list<string>
     */
    private static function statuses(ServerCheck $check): array
    {
        \clearstatcache();

        return \array_map(static fn (CheckResult $result): string => $result->status->value, $check->run());
    }

    private static function remove(string $path): void
    {
        if (\is_dir($path) && !\is_link($path)) {
            foreach (\array_diff((array) \scandir($path), ['.', '..']) as $entry) {
                self::remove($path . '/' . $entry);
            }
            \rmdir($path);
        } else {
            \unlink($path);
        }
    }
}

final class MemoryLogger extends AbstractLogger
{
    /** @var list<string> */
    public array $levels = [];

    public function log($level, string|\Stringable $message, array $context = []): void
    {
        $this->levels[] = \is_string($level) ? $level : '';
    }
}
