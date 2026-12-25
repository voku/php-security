<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HtmlSanitizer\HtmlSanitizerConfig;
use voku\PhpSecurity\Sanitization\SanitizationFailed;
use voku\PhpSecurity\Sanitization\SymfonyHtmlSanitizer;

final class SymfonyHtmlSanitizerTest extends TestCase
{
    #[DataProvider('htmlProvider')]
    public function testSanitize(string $html, string $expected): void
    {
        $result = (new SymfonyHtmlSanitizer())->sanitize($html);

        self::assertSame($expected, $result->value);
        self::assertSame($expected !== $html, $result->wasModified);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function htmlProvider(): iterable
    {
        yield 'empty' => ['', ''];
        yield 'normal html' => ['<p>Some <strong>text</strong></p>', '<p>Some <strong>text</strong></p>'];
        yield 'open tags' => ['<b>open <i>tags', '<b>open <i>tags</i></b>'];
        yield 'end tag of the page' => ['one</div>two', 'onetwo'];
        yield 'relative urls' => ['<a href=/x>x</a><img src=/y.png>', '<a href="/x">x</a><img src="/y.png" />'];
        yield 'script and event handler' => ['<p onclick="alert(1)">one</p><script>alert(1)</script>', '<p>one</p>'];
        yield 'javascript link' => ['<a href="java&#10;script:alert(1)">one</a>', '<a>one</a>'];
        yield 'unknown attributes' => ['<p class="a" data-x="b" onfoo="c">one</p>', '<p>one</p>'];
    }

    public function testOwnConfig(): void
    {
        $sanitizer = new SymfonyHtmlSanitizer((new HtmlSanitizerConfig())->allowElement('p', ['class'])->withMaxInputLength(-1));

        self::assertSame('<p class="a">one </p>', $sanitizer->sanitize('<p class="a" id="b">one <b>two</b></p>')->value);
        self::assertSame(200_007, \strlen($sanitizer->sanitize('<p>' . \str_repeat('x', 200_000) . '</p>')->value));
    }

    public function testLongTextIsNotCut(): void
    {
        $sanitizer = new SymfonyHtmlSanitizer();
        self::assertSame(100_000, \strlen($sanitizer->sanitize(\str_repeat('x', 100_000))->value));

        $this->expectException(SanitizationFailed::class);
        $sanitizer->sanitize(\str_repeat('x', 100_001));
    }

    public function testMalformedUtf8IsNotLost(): void
    {
        $this->expectException(SanitizationFailed::class);
        (new SymfonyHtmlSanitizer())->sanitize("a\xFFb");
    }
}
