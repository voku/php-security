<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use voku\PhpSecurity\Upload\ClamAvScanner;
use voku\PhpSecurity\Upload\ScanFailed;
use voku\PhpSecurity\Upload\ScanResult;
use voku\PhpSecurity\Upload\UploadRejection;
use voku\PhpSecurity\Upload\UploadValidator;
use voku\PhpSecurity\Upload\VirusScanner;

final class UploadTest extends TestCase
{
    private const string PNG = "\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01\x08\x06\0\0\0\x1f\x15\xc4\x89";

    private string $directory = '';

    /**
     * @var resource|null
     */
    private $daemon;

    protected function setUp(): void
    {
        $this->directory = \sys_get_temp_dir() . '/php-security-' . \bin2hex(\random_bytes(8));
        \mkdir($this->directory, 0700);
    }

    protected function tearDown(): void
    {
        if ($this->daemon !== null) {
            \proc_terminate($this->daemon);
            \proc_close($this->daemon);
        }
        foreach ((array) \glob($this->directory . '/*') as $file) {
            \unlink((string) $file);
        }
        \rmdir($this->directory);
    }

    public function testClamAvScannerFindsMalwareInTheUnchangedContent(): void
    {
        $content = \random_bytes(200_000) . 'inert-test-marker';
        $result = $this->scanner('scan')->scanFile($this->file($content));

        self::assertTrue($result->isInfected());
        self::assertSame('Test.' . \md5($content), $result->signature);
    }

    public function testClamAvScannerAcceptsCleanAndEmptyFiles(): void
    {
        self::assertFalse($this->scanner('scan')->scanFile($this->file('harmless'))->isInfected());
        $this->stopDaemon();
        self::assertFalse($this->scanner('scan')->scanFile($this->file(''))->isInfected());
    }

    #[DataProvider('provideFailures')]
    public function testClamAvScannerNeverReportsAFailureAsClean(string $mode, string $message): void
    {
        $this->expectException(ScanFailed::class);
        $this->expectExceptionMessage($message);
        $this->scanner($mode, 1.0)->scanFile($this->file('harmless'));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideFailures(): iterable
    {
        yield 'error' => ['error', "Can't allocate memory ERROR"];
        yield 'response without its end' => ['cut-off', 'without a result'];
        yield 'no response' => ['silent', 'without a result'];
        yield 'too long' => ['long', 'is too long'];
        yield 'timeout' => ['hang', 'took too long'];
        yield 'slow response' => ['trickle', 'took too long'];
    }

    public function testClamAvScannerReportsTheSizeLimitOfTheDaemon(): void
    {
        $this->expectException(ScanFailed::class);
        $this->scanner('limit', 5.0)->scanFile($this->file(\str_repeat('x', 5_000_000)));
    }

    public function testClamAvScannerDoesNotTrustAnOkBeforeTheEndOfTheFile(): void
    {
        $this->expectException(ScanFailed::class);
        $this->scanner('early-ok', 5.0)->scanFile($this->file(\str_repeat('x', 5_000_000)));
    }

    public function testClamAvScannerWithoutDaemonOrFile(): void
    {
        $scanner = new ClamAvScanner('unix://' . $this->directory . '/missing.sock');
        self::assertFalse($scanner->isAvailable());

        foreach ([$this->file('x'), $this->directory, $this->directory . '/missing', 'php://memory'] as $path) {
            try {
                $scanner->scanFile($path);
                self::fail('The scan must fail.');
            } catch (ScanFailed $e) {
                self::assertStringNotContainsString($this->directory, $e->getMessage());
            }
        }
    }

    public function testClamAvScannerPing(): void
    {
        self::assertTrue($this->scanner('scan')->isAvailable());
        $this->stopDaemon();
        self::assertFalse($this->scanner('no-pong')->isAvailable());
    }

    #[DataProvider('provideInvalidSettings')]
    public function testClamAvScannerRejectsInvalidSettings(string $address, float $timeout): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new ClamAvScanner($address, $timeout);
    }

    /**
     * @return iterable<string, array{string, float}>
     */
    public static function provideInvalidSettings(): iterable
    {
        yield 'path without scheme' => ['/var/run/clamd.ctl', 1.0];
        yield 'zero' => ['tcp://127.0.0.1:3310', 0.0];
        yield 'infinite' => ['tcp://127.0.0.1:3310', \INF];
    }

    /**
     * @param array<string, mixed> $changes
     */
    #[DataProvider('provideUploads')]
    public function testUploadValidator(?UploadRejection $expected, string $content, array $changes = []): void
    {
        $file = $changes + [
            'error' => \UPLOAD_ERR_OK,
            'tmp_name' => $this->file($content),
            'name' => 'image.png',
            // claims of the client, which must not matter
            'size' => 1,
            'type' => 'image/png',
        ];

        self::assertSame($expected, $this->validator(null)->validate($file));
    }

    /**
     * @return iterable<string, array{0: UploadRejection|null, 1: string, 2?: array<string, mixed>}>
     */
    public static function provideUploads(): iterable
    {
        yield 'valid' => [null, self::PNG];
        yield 'upper case' => [null, self::PNG, ['name' => 'IMAGE.PNG']];
        yield 'wrong claims' => [null, self::PNG, ['size' => 10_000_000, 'type' => 'text/html']];
        yield 'other content' => [UploadRejection::TypeNotAllowed, '<?php echo 1;'];
        yield 'other extension' => [UploadRejection::ExtensionNotAllowed, self::PNG, ['name' => 'image.php']];
        yield 'extension of another type' => [UploadRejection::ExtensionNotAllowed, self::PNG, ['name' => 'image.pdf']];
        yield 'no extension' => [UploadRejection::ExtensionNotAllowed, self::PNG, ['name' => 'png']];
        yield 'NUL byte' => [UploadRejection::NameNotAllowed, self::PNG, ['name' => "image.php\0.png"]];
        yield 'path' => [UploadRejection::NameNotAllowed, self::PNG, ['name' => '../image.png']];
        yield 'windows path' => [UploadRejection::NameNotAllowed, self::PNG, ['name' => '..\\image.png']];
        yield 'real size' => [UploadRejection::TooLarge, self::PNG . \str_repeat('x', 2000)];
        yield 'empty' => [UploadRejection::Empty, ''];
        yield 'PHP limit' => [UploadRejection::TooLarge, '', ['error' => \UPLOAD_ERR_INI_SIZE]];
        yield 'partial' => [UploadRejection::Incomplete, '', ['error' => \UPLOAD_ERR_PARTIAL]];
        yield 'no file' => [UploadRejection::NoFile, '', ['error' => \UPLOAD_ERR_NO_FILE]];
        yield 'disk' => [UploadRejection::ServerError, '', ['error' => \UPLOAD_ERR_CANT_WRITE]];
        yield 'unknown error' => [UploadRejection::ServerError, '', ['error' => 99]];
        yield 'several files' => [UploadRejection::Malformed, self::PNG, ['tmp_name' => ['a', 'b']]];
        yield 'no error code' => [UploadRejection::Malformed, self::PNG, ['error' => null]];
        yield 'no path' => [UploadRejection::Malformed, self::PNG, ['tmp_name' => '']];
    }

    public function testUploadValidatorAcceptsOnlyRealUploadsByDefault(): void
    {
        $validator = new UploadValidator(['image/png' => ['png']], 1000, null);

        self::assertSame(UploadRejection::Malformed, $validator->validate([
            'error' => \UPLOAD_ERR_OK,
            'tmp_name' => $this->file(self::PNG),
            'name' => 'image.png',
        ]));
    }

    public function testUploadValidatorUsesTheScanner(): void
    {
        $file = ['error' => \UPLOAD_ERR_OK, 'tmp_name' => $this->file(self::PNG), 'name' => 'image.png'];

        self::assertNull($this->validator(ScanResult::clean())->validate($file));
        self::assertSame(UploadRejection::Infected, $this->validator(ScanResult::infected('Test'))->validate($file));

        $this->expectException(ScanFailed::class);
        $this->validator(new ScanFailed('not reachable'))->validate($file);
    }

    private function validator(ScanResult|ScanFailed|null $result): UploadValidator
    {
        $scanner = $result === null ? null : new class ($result) implements VirusScanner {
            public function __construct(private readonly ScanResult|ScanFailed $result)
            {
            }

            public function scanFile(string $path): ScanResult
            {
                return $this->result instanceof ScanFailed ? throw $this->result : $this->result;
            }
        };

        return new UploadValidator(['image/png' => ['png'], 'application/pdf' => ['pdf']], 1000, $scanner, \is_file(...));
    }

    private function file(string $content): string
    {
        $path = $this->directory . '/' . \bin2hex(\random_bytes(8));
        \file_put_contents($path, $content);

        return $path;
    }

    private function scanner(string $mode, float $timeout = 5.0): ClamAvScanner
    {
        $socket = $this->directory . '/' . \bin2hex(\random_bytes(4)) . '.sock';
        $daemon = \proc_open(
            [\PHP_BINARY, __DIR__ . '/../Fixture/fake-clamd.php', $socket, $mode],
            [1 => ['pipe', 'w']],
            $pipes,
        );
        self::assertIsResource($daemon);
        $this->daemon = $daemon;
        self::assertSame("ready\n", \fgets($pipes[1]));

        return new ClamAvScanner('unix://' . $socket, $timeout);
    }

    private function stopDaemon(): void
    {
        if ($this->daemon !== null) {
            \proc_terminate($this->daemon);
            \proc_close($this->daemon);
            $this->daemon = null;
        }
    }
}
