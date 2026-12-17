<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Tests\Unit;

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
}
