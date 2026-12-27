<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use voku\helper\AntiXSS;
use voku\PhpSecurity\Sanitization\RepairingXssSanitizer;
use voku\PhpSecurity\Sanitization\SanitizationFailed;
use voku\PhpSecurity\Sanitization\XssSanitizer;

final class RepairingXssSanitizerTest extends TestCase
{
    #[DataProvider('htmlProvider')]
    public function testSanitize(string $html, string $expected): void
    {
        $sanitizer = new RepairingXssSanitizer();
        $result = $sanitizer->sanitize($html);

        self::assertSame($expected, $result->value);
        self::assertSame($expected !== $html, $result->wasModified);
        self::assertSame($expected, (new AntiXSS())->xss_clean($expected), 'anti-xss finds nothing in the result.');
        self::assertSame($expected, $sanitizer->sanitize($expected)->value, 'The second result is the same.');
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function htmlProvider(): iterable
    {
        foreach ([
            'empty' => '',
            'spaces' => " \n",
            'text' => 'Grüße 😀 & "a" 1 < 2',
            'normal html' => '<h2 id="a">Title</h2><p class="b">Some <strong>bold</strong> text<br>and a <a href="https://example.com/?a=1&amp;b=2" title="x &gt; y">link</a></p>',
            'text before a paragraph' => 'text <p>one</p> text <p>two</p> text',
            'spaces around' => "\n  <p>one</p>\n",
            'unknown tag and data attribute' => '<x-y data-z="1">x</x-y>',
            'template syntax' => '{{ name }} @click [a] {b}',
        ] as $name => $html) {
            yield $name => [$html, $html];
        }

        yield 'open tags' => ['<b>open <i>tags', '<b>open <i>tags</i></b>'];
        yield 'open paragraphs' => ['<p>one<p>two', '<p>one</p><p>two</p>'];
        yield 'end tag of the page' => ['one</div>two', 'onetwo'];
        yield 'missing quotes' => ['<p title=x lang=en>y</p>', '<p title="x" lang="en">y</p>'];
        yield 'open quote' => ['<p>x</p><a title="y', '<p>x</p>&lt;a '];
        yield 'script' => ['<p>one<script>alert(1)</script>', '<p>one</p>'];
        yield 'event handler' => ['<p onclick="alert(1)">one', '<p>one</p>'];
    }

    /**
     * INFO: anti-xss 4.2 empties the address, 4.1 keeps the harmless rest "(1)".
     */
    public function testRemovesAJavascriptLink(): void
    {
        $sanitizer = new RepairingXssSanitizer();
        $result = $sanitizer->sanitize('<a href="javascript:alert(1)">one');

        self::assertTrue($result->wasModified);
        self::assertContains($result->value, ['<a href="">one</a>', '<a href="(1)">one</a>']);
        self::assertSame($result->value, $sanitizer->sanitize($result->value)->value, 'The second result is the same.');
    }

    /**
     * Neither anti-xss nor the repair alone is enough here: anti-xss sees no attribute, and the repair makes one out of the text.
     */
    public function testRepairCannotBringAnEventHandlerBack(): void
    {
        $html = '<b `= onfoo="<br>`>x</b>';

        self::assertStringContainsString('onfoo=', (new XssSanitizer())->sanitize($html)->value);
        self::assertSame(0, $this->countInPage((new RepairingXssSanitizer())->sanitize($html)->value, '//*[@onfoo]'));
    }

    #[DataProvider('brokenHtmlProvider')]
    public function testBrokenHtmlDoesNotChangeTheRestOfThePage(string $html): void
    {
        $sanitizer = new RepairingXssSanitizer();
        $result = $sanitizer->sanitize($html)->value;

        self::assertSame(1, $this->countInPage($result, '/html/body/i[@id="next"]'), $result);
        self::assertSame($result, $sanitizer->sanitize($result)->value, 'The result is read in the same way again.');
    }

    /**
     * INFO: the result of such HTML depends on the version of libxml.
     *
     * @return iterable<int, array{string}>
     */
    public static function brokenHtmlProvider(): iterable
    {
        yield ['<b>x'];
        yield ['</div><b>x'];
        yield ['<p title="x'];
        yield ['<p javascript:x title="><b>x">y</p>'];
        yield ['<p a/=title="><b>x">y</p>'];
        yield ['<p langdocument.cookie / =title="><b>x">y</p>'];
        yield ['<table><b><td>x'];
        yield ['<!-- x'];
    }

    private function countInPage(string $html, string $xpath): int
    {
        $document = new \DOMDocument();
        $document->loadHTML('<!DOCTYPE html><html><body><div>' . $html . '</div><i id="next">y</i></body></html>', \LIBXML_NOERROR);
        $nodes = (new \DOMXPath($document))->query($xpath);
        self::assertInstanceOf(\DOMNodeList::class, $nodes);

        return $nodes->length;
    }

    public function testUsesTheGivenSanitizer(): void
    {
        $sanitizer = new RepairingXssSanitizer(new XssSanitizer(['style']));

        self::assertSame('<p style="color: red">x</p>', $sanitizer->sanitize('<p style="color: red">x')->value);
    }

    public function testFailsIfTheHtmlIsNeverClean(): void
    {
        $looks = 0;
        $sanitizer = new RepairingXssSanitizer(new XssSanitizer(static function () use (&$looks): AntiXSS {
            // every look finds something else to remove
            return (new AntiXSS())->addNeverAllowedRegex(['a' . $looks => 'a' . ++$looks]);
        }));

        try {
            $sanitizer->sanitize('<p>a0');
            self::fail('The HTML must be rejected.');
        } catch (SanitizationFailed) {
            self::assertSame(6, $looks, 'The first look and one after each of the five repairs.');
        }
    }

    public function testFailsForAWholePage(): void
    {
        $sanitizer = new RepairingXssSanitizer(new XssSanitizer(
            static fn (): AntiXSS => (new AntiXSS())->removeEvilHtmlTags(['html', 'body']),
        ));

        $this->expectException(SanitizationFailed::class);
        $sanitizer->sanitize('<html><body><p>x</p></body></html>');
    }
}
