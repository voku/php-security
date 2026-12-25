<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\TestCase;
use voku\PhpSecurity\Escaping\Escaper;
use voku\PhpSecurity\Escaping\UrlAllowlist;

final class EscaperTest extends TestCase
{
    public function testHtml(): void
    {
        self::assertSame('&lt;b title=&quot;x&quot;&gt; &amp;amp; &#039;ä&#039;', Escaper::html('<b title="x"> &amp; \'ä\''));
        self::assertSame("a\u{FFFD}b", Escaper::html("a\xFFb"));
        self::assertSame('', Escaper::html(''));
    }

    public function testAttribute(): void
    {
        self::assertSame('Müller-1.0', Escaper::attribute('Müller-1.0'));
        self::assertSame('x&#32;onclick&#61;alert(1)', Escaper::attribute('x onclick=alert(1)'));

        for ($i = 0; $i < 128; ++$i) {
            $escaped = Escaper::attribute(\chr($i));
            self::assertDoesNotMatchRegularExpression('/[\t\n\f\r "\'`=<>\/]/', $escaped);
        }
    }

    /**
     * An HTML parser reads the same value again, also if the quotes are forgotten.
     */
    #[RequiresPhpExtension('dom')]
    public function testAttributeInHtml(): void
    {
        // without the control characters which libxml does not read
        foreach ([9, 10, 13, ...\range(32, 126)] as $i) {
            $text = 'a' . \chr($i) . 'onclick=x' . \chr($i);
            foreach (['', '"', '\''] as $quote) {
                $document = new \DOMDocument();
                $document->loadHTML(
                    '<!DOCTYPE html><p title=' . $quote . Escaper::attribute($text) . $quote . '>x</p>',
                    \LIBXML_NOERROR,
                );
                $element = $document->getElementsByTagName('p')->item(0);
                self::assertSame($text, $element?->getAttribute('title'), 'Character ' . $i);
                self::assertCount(1, $element->attributes);
                self::assertSame('x', $element->textContent);
            }
        }
    }

    public function testUrl(): void
    {
        self::assertSame('https:&#47;&#47;example.com&#47;?a&#61;1&amp;b&#61;%22', Escaper::url('https://example.com/?a=1&b=%22'));
        self::assertSame('', Escaper::url('javascript:alert(1)'));
        self::assertSame('', Escaper::url('http://example.com/', new UrlAllowlist(['https'])));
    }

    public function testJs(): void
    {
        self::assertSame('"\u003C\/script\u003E\u0026\u0027\u0022"', Escaper::js('</script>&\'"'));
        self::assertSame('"\u2028\u2029"', Escaper::js("\u{2028}\u{2029}"));
        self::assertSame('{"a":[1,null,true,"\ufffd"]}', Escaper::js(['a' => [1, null, true, "\xFF"]]));
        self::assertSame('&quot;a&#32;b&quot;', Escaper::attribute(Escaper::js('a b')));

        $this->expectException(\JsonException::class);
        Escaper::js(\NAN);
    }

    #[DataProvider('urlProvider')]
    public function testUrlAllowlist(string $url, bool $allowed, bool $allowedWithoutRelative): void
    {
        self::assertSame($allowed, (new UrlAllowlist())->allows($url));
        self::assertSame($allowedWithoutRelative, (new UrlAllowlist(allowRelative: false))->allows($url));
    }

    /**
     * @return iterable<string, array{string, bool, bool}>
     */
    public static function urlProvider(): iterable
    {
        foreach (['https://example.com', 'HTTP://example.com', 'mailto:a@example.com', 'tel:+49123', '//example.com/x', '/\\example.com', "ht\ntps://example.com", ' https://example.com'] as $url) {
            yield 'absolute ' . \json_encode($url) => [$url, true, true];
        }
        foreach (['', '/a', 'a/b:c', '?a=b:c', '#a:b', './a:b', 'a\\b:c', 'a', "\u{A0}a", '/ /example.com'] as $url) {
            yield 'relative ' . \json_encode($url) => [$url, true, false];
        }
        foreach (
            [
                'javascript:alert(1)', 'JavaScript:alert(1)', "java\tscript:alert(1)", "java\r\nscript\n:alert(1)", " \x01javascript:alert(1)",
                "\0javascript:alert(1)", "\u{A0}javascript:alert(1)", "\u{FEFF}javascript:alert(1)", 'vbscript:x', 'data:text/html,x', 'blob:x',
                'file:///etc/passwd', 'view-source:javascript:x', 'a:b', ':a', '1:2', 'https&colon;x:y', 'ht tps://example.com', "https\0:x", 'https ://example.com',
            ] as $url
        ) {
            yield 'not allowed ' . \json_encode($url) => [$url, false, false];
        }
    }

    #[DataProvider('forbiddenSchemeProvider')]
    public function testForbiddenSchemes(string $scheme): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new UrlAllowlist([$scheme]);
    }

    /**
     * @return iterable<array{string}>
     */
    public static function forbiddenSchemeProvider(): iterable
    {
        foreach (['javascript', 'vbscript', 'data', 'blob', 'filesystem', 'HTTPS', 'https:', '', "https\n"] as $scheme) {
            yield [$scheme];
        }
    }

    public function testOnlyHttps(): void
    {
        $allowlist = new UrlAllowlist(['https']);

        self::assertTrue($allowlist->allows('https://example.com'));
        self::assertTrue($allowlist->allows('/path'));
        self::assertFalse($allowlist->allows('//example.com'), 'This is "http:" in a page with "http:".');
    }

    public function testWithoutHttp(): void
    {
        $allowlist = new UrlAllowlist(['mailto']);

        self::assertTrue($allowlist->allows('/path'));
        self::assertFalse($allowlist->allows('//example.com'));
        self::assertFalse($allowlist->allows('\\\\example.com'));
        self::assertFalse($allowlist->allows("/\t/example.com"));
    }
}
