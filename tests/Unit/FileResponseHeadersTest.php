<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Tests\Unit;

use Nyholm\Psr7\Response;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use voku\PhpSecurity\Guard\GuardViolation;
use voku\PhpSecurity\Http\FileResponseHeaders;

final class FileResponseHeadersTest extends TestCase
{
    #[DataProvider('provideFilenames')]
    public function testAttachment(string $filename, string $expected): void
    {
        $headers = FileResponseHeaders::attachment($filename, 'application/pdf')->all();

        self::assertSame('attachment; ' . $expected, $headers['Content-Disposition']);
        self::assertSame('application/pdf', $headers['Content-Type']);
        self::assertSame('nosniff', $headers['X-Content-Type-Options']);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideFilenames(): iterable
    {
        yield 'plain' => ['report 1.pdf', 'filename="report 1.pdf"'];
        yield 'umlaut' => ['Übersicht.pdf', "filename=\"_bersicht.pdf\"; filename*=UTF-8''%C3%9Cbersicht.pdf"];
        yield 'quote' => ['a";x="b.pdf', "filename=\"a_;x=_b.pdf\"; filename*=UTF-8''a%22%3Bx%3D%22b.pdf"];
        yield 'percent' => ['100%41.pdf', "filename=\"100_41.pdf\"; filename*=UTF-8''100%2541.pdf"];
        yield 'header injection' => ["a\r\nSet-Cookie: x=1.pdf", 'filename="aSet-Cookie: x=1.pdf"'];
        yield 'path' => ['/etc/../a.pdf', 'filename="a.pdf"'];
        yield 'windows path' => ['C:\\temp\\a.pdf', 'filename="a.pdf"'];
        yield 'right-to-left override' => ["a\u{202E}fdp.exe", 'filename="afdp.exe"'];
        yield 'invalid UTF-8' => ["\xDCbersicht\n.pdf", 'filename="_bersicht_.pdf"'];
        yield 'hidden' => ['.htaccess', 'filename="htaccess"'];
        yield 'trailing dot' => ['a.exe. .', 'filename="a.exe"'];
        yield 'nothing left' => ['../..', 'filename="download"'];
        yield 'empty' => ['', 'filename="download"'];
    }

    public function testSandboxedInline(): void
    {
        $headers = FileResponseHeaders::sandboxedInline('text/html; charset=utf-8')->all();

        self::assertSame('inline', $headers['Content-Disposition']);
        self::assertStringStartsWith("sandbox; default-src 'none';", $headers['Content-Security-Policy']);
        self::assertSame('nosniff', $headers['X-Content-Type-Options']);
    }

    public function testContentTypeWithLineBreak(): void
    {
        $this->expectException(GuardViolation::class);
        FileResponseHeaders::attachment('a.pdf', "text/html\r\nX-Test: 1");
    }

    public function testReplacesTheHeadersOfTheApplication(): void
    {
        $response = new Response(200, [
            'Content-Type' => 'text/html',
            'Content-Disposition' => 'inline',
            'content-security-policy' => "script-src 'unsafe-inline'",
        ]);

        $inline = FileResponseHeaders::sandboxedInline('image/svg+xml');
        foreach ([$inline, $inline->withHeader('X-Test', '1'), $inline->without('X-Test')] as $headers) {
            $applied = $headers->applyToPsr7($response);
            self::assertStringStartsWith('sandbox;', $applied->getHeaderLine('Content-Security-Policy'));
            self::assertSame('image/svg+xml', $applied->getHeaderLine('Content-Type'));
        }

        $applied = FileResponseHeaders::attachment('a.html')->applyToPsr7($response);
        self::assertSame('attachment; filename="a.html"', $applied->getHeaderLine('Content-Disposition'));
        self::assertSame('application/octet-stream', $applied->getHeaderLine('Content-Type'));

        // an explicit decision of the caller
        self::assertSame('text/html', $inline->applyToPsr7($response, overwrite: false)->getHeaderLine('Content-Type'));
    }

    public function testSendReplacesTheHeadersOfTheApplication(): void
    {
        $command = [\PHP_BINARY, '-S', '127.0.0.1:0', __DIR__ . '/../Fixtures/file-response.php'];
        $process = \proc_open($command, [1 => ['file', '/dev/null', 'w'], 2 => ['pipe', 'w']], $pipes);
        self::assertIsResource($process);

        try {
            \stream_set_timeout($pipes[2], 10);
            $started = (string) \fgets($pipes[2]);
            self::assertSame(1, \preg_match('~\(http://127\.0\.0\.1:(\d+)\) started~', $started, $match), $started);

            $socket = \stream_socket_client('tcp://127.0.0.1:' . $match[1], timeout: 10);
            self::assertIsResource($socket);
            \stream_set_timeout($socket, 10);
            \fwrite($socket, "GET / HTTP/1.0\r\n\r\n");
            $response = (string) \stream_get_contents($socket);
            \fclose($socket);
        } finally {
            \proc_terminate($process);
            \proc_close($process);
        }

        self::assertStringContainsString("\r\nContent-Security-Policy: sandbox;", $response);
        self::assertStringContainsString('image/svg+xml', $response);
        self::assertStringNotContainsString('text/html', $response);
        self::assertStringNotContainsString('unsafe-inline', $response);
        self::assertSame(1, \preg_match_all('/^Content-Type:/mi', $response));
    }
}
