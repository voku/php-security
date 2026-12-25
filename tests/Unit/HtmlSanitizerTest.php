<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RequiresPhp;
use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\TestCase;
use voku\PhpSecurity\Escaping\UrlAllowlist;
use voku\PhpSecurity\Sanitization\HtmlSanitizer;
use voku\PhpSecurity\Sanitization\SanitizationFailed;

/**
 * INFO: the HTML5 parser needs PHP 8.4, so with PHP 8.3 only testNeedsPhp84() runs.
 */
final class HtmlSanitizerTest extends TestCase
{
    #[RequiresPhp('< 8.4.0')]
    public function testNeedsPhp84(): void
    {
        self::assertFalse(HtmlSanitizer::isSupported());

        $this->expectException(\LogicException::class);
        new HtmlSanitizer();
    }

    #[RequiresPhp('>= 8.4.0')]
    #[RequiresPhpExtension('dom')]
    #[DataProvider('htmlProvider')]
    public function testSanitize(string $html, string $expected): void
    {
        $result = (new HtmlSanitizer())->sanitize($html);

        self::assertSame($expected, $result->value);
        self::assertSame($expected !== $html, $result->wasModified);
        self::assertOnlyAllowedHtml($result->value);
        self::assertSame($expected, (new HtmlSanitizer())->sanitize($expected)->value, 'The second result is the same.');
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function htmlProvider(): iterable
    {
        yield 'empty' => ['', ''];
        yield 'text' => ['Hello', 'Hello'];
        yield 'normal html' => [
            '<h2 lang="en">Title</h2><p>Some <strong>bold</strong> text<br>and a <a href="https://example.com/?a=1&amp;b=2" title="x">link</a></p>',
            '<h2 lang="en">Title</h2><p>Some <strong>bold</strong> text<br>and a <a href="https://example.com/?a=1&amp;b=2" title="x">link</a></p>',
        ];
        yield 'image' => ['<img alt="A &quot;b&quot;" src=/a.png width=10 onerror=alert(1)>', '<img alt="A &quot;b&quot;" src="/a.png" width="10">'];
        yield 'table' => ['<table><tr><td colspan=2>x</table>', '<table><tbody><tr><td colspan="2">x</td></tr></tbody></table>'];

        // only the notation changes
        yield 'special characters' => ['1 < 2 & "a" > \'b\'', '1 &lt; 2 &amp; "a" &gt; \'b\''];
        yield 'quotes in text' => ['"a" \'b\'', '"a" \'b\''];
        yield 'open tags' => ['<b>open <i>tags', '<b>open <i>tags</i></b>'];
        yield 'end tags of the page' => ['a</div></body></html>b', 'ab'];
        yield 'uppercase' => ['<P TITLE=x>y</P>', '<p title="x">y</p>'];
        yield 'no-break space and emoji' => ["a&nbsp;b \u{1F600}", "a\u{A0}b \u{1F600}"];
        yield 'line break in pre' => ["<pre>\n\n a\n b</pre>", "<pre>\n\n a\n b</pre>"];
        yield 'carriage return' => ['<p title="a&#13;b">c&#13;d</p>', '<p title="a&#13;b">c&#13;d</p>'];

        // attributes with code in the name, but only text in the value
        yield 'harmless text' => [
            '<p title="JavaScript: The Good Parts">document.cookie is explained here</p>',
            '<p title="JavaScript: The Good Parts">document.cookie is explained here</p>',
        ];
        yield 'encoded tag stays text' => ['&lt;script&gt;alert(1)&lt;/script&gt;', '&lt;script&gt;alert(1)&lt;/script&gt;'];

        // the content of unknown tags is kept
        yield 'unknown tag' => ['<foo onclick=alert(1)>a <b>b</b></foo>', 'a <b>b</b>'];
        yield 'form' => ['<form action=/x><input value=a><button formaction=/y>Send</button></form>', 'Send'];
        yield 'textarea' => ['<textarea><img src=x onerror=alert(1)></textarea>', '&lt;img src=x onerror=alert(1)&gt;'];

        // removed with the content
        yield 'script' => ['a<script>alert(1)</script>b', 'ab'];
        yield 'style' => ['a<style>p{color:red}</style>b', 'ab'];
        yield 'iframe' => ['a<iframe src=javascript:alert(1)><p>x</p></iframe>b', 'ab'];
        yield 'svg' => ['a<svg onload=alert(1)><a xlink:href="javascript:alert(1)"><text>x</text></a></svg>b', 'ab'];
        yield 'template' => ['a<template><img src=x onerror=alert(1)></template>b', 'ab'];
        yield 'object' => ['a<object data=x><embed src=y></object>b', 'ab'];
        yield 'comment' => ['a<!-- <b>x</b> -->b<!doctype html>c<?php echo 1; ?>d', 'abcd'];

        // attributes
        yield 'event handler' => ['<p onclick=alert(1) OnFocus="alert(1)" title=x/onclick=alert(1)>a</p>', '<p title="x/onclick=alert(1)">a</p>'];
        yield 'not allowed by default' => ['<p style="color:red" class=a id=b name=c data-d=e>a</p>', '<p>a</p>'];
        yield 'text in front of a quoted value' => ['<p javascript:x title="><b>text">u</p>', '<p title="&gt;&lt;b&gt;text">u</p>'];
        yield 'code as attribute name' => ['<p document.cookie="><b>text">u</p>', '<p>u</p>'];

        // URLs
        yield 'javascript' => ['<a href="javascript:alert(1)">a</a>', '<a>a</a>'];
        yield 'javascript, encoded' => ['<a href="&#1;Java&#10;Script&colon;alert(1)" title=b>a</a>', '<a title="b">a</a>'];
        yield 'data' => ['<img src="data:image/svg+xml,x" alt=a>', '<img alt="a">'];
        yield 'cite' => ['<blockquote cite="vbscript:x">a</blockquote>', '<blockquote>a</blockquote>'];

        // known tricks against sanitizers: the browser reads the result in another way than the sanitizer
        yield 'mathml and style' => [
            '<math><mtext><table><mglyph><style><!--</style><img title="--&gt;&lt;img src=1 onerror=alert(1)&gt;">',
            '',
        ];
        yield 'svg and style' => ['<svg></p><style><a id="</style><img src=1 onerror=alert(1)>">', '<p></p><img src="1">"&gt;'];
        yield 'noscript' => ['<noscript><p title="</noscript><img src=x onerror=alert(1)>">', ''];
        yield 'nested forms' => [
            '<form><math><mtext></form><form><mglyph><style></math><img src onerror=alert(1)></style></mglyph></mtext></math></form>',
            '',
        ];
        yield 'plaintext' => ['<plaintext><script>alert(1)</script>', '&lt;script&gt;alert(1)&lt;/script&gt;'];
        yield 'frameset' => ['<frameset onload=alert(1)><frame src=x></frameset>a', 'a'];
        yield 'body' => ['<body onload=alert(1)>a', 'a'];
    }

    #[RequiresPhp('>= 8.4.0')]
    #[RequiresPhpExtension('dom')]
    public function testInvalidUtf8AndNullBytes(): void
    {
        $sanitizer = new HtmlSanitizer();

        self::assertSame("<p title=\"a\u{FFFD}b\">\u{FFFD}c</p>", $sanitizer->sanitize("<p title=\"a\xFFb\">\xC3c</p>")->value);
        self::assertSame("<p title=\"a\u{FFFD}b\">cd</p>", $sanitizer->sanitize("<p title=\"a\0b\">c\0d</p>")->value);
        self::assertSame('alert(1)', $sanitizer->sanitize("<scr\0ipt>alert(1)</scr\0ipt>")->value);
        // the text is always UTF-8, so other encodings cannot hide a tag
        self::assertSame('+ADw-script+AD4-', $sanitizer->sanitize('<meta charset=utf-7>+ADw-script+AD4-')->value);
    }

    /**
     * Combinations which confused filters with regular expressions, see the "AttributeValueBreakoutTest" of voku/anti-xss.
     */
    #[RequiresPhp('>= 8.4.0')]
    #[RequiresPhpExtension('dom')]
    public function testCombinationsOfAttributes(): void
    {
        $texts = [
            'javascript:x', 'j&#97;vascript:x', 'vbscript:x', 'document.cookie', '.innerHTML', 'expression(', '&lt;script&gt;', 'style=',
            'onclick=', 'onclick=x', 'formaction=x', 'xlink:href=javascript:x', 'srcdoc=', '</script', '=', '/', '`', "\0", '<!--', '<',
        ];
        $prefixes = ['', 'lang=', 'lang= ', 'lang=a ', 'lang="a" ', "lang\n=\n", 'title="', 'title=\''];
        $suffixes = [' title=', ' id=1 title=', "\n\ttitle = ", '=', ' =title=', '/title='];
        $values = [
            '><img src=x onerror=alert(1)><script>alert(2)</script><b class=x>y',
            ' onclick=alert(1) onfocus=alert(2) autofocus style=x srcdoc=x x=',
            '><svg onload=alert(1)><iframe src=javascript:alert(2)></iframe><a href=javascript:alert(3)>y</a>',
            '&gt;&lt;img src=x onerror&#61;alert(1)&gt;',
            '--><!--><math><mtext><style><img title="</style><img src=x onerror=alert(1)>">',
        ];

        $sanitizer = new HtmlSanitizer([...HtmlSanitizer::DEFAULT_TAGS, 'span' => ['class', 'data-id']]);
        foreach (['p', 'span', 'x', 'svg', 'textarea'] as $tag) {
            foreach ($texts as $text) {
                foreach ($prefixes as $prefix) {
                    foreach ($suffixes as $suffix) {
                        foreach (['"', '\''] as $quote) {
                            $html = '';
                            foreach ($values as $value) {
                                $html .= "<{$tag} {$prefix}{$text}{$suffix}{$quote}{$value}{$quote}>u</{$tag}>";
                            }
                            self::assertOnlyAllowedHtml($sanitizer->sanitize($html)->value);
                        }
                    }
                }
            }
        }
    }

    #[RequiresPhp('>= 8.4.0')]
    #[RequiresPhpExtension('dom')]
    public function testCorpus(): void
    {
        $sanitizer = new HtmlSanitizer();
        foreach (['malicious', 'known-misses', 'benign', 'known-false-positives'] as $name) {
            $json = \file_get_contents(__DIR__ . '/../Corpus/' . $name . '.json');
            self::assertIsString($json);
            $corpus = \json_decode($json, true, 512, \JSON_THROW_ON_ERROR);
            self::assertIsArray($corpus);
            \array_walk_recursive($corpus, static function (mixed $text) use ($sanitizer): void {
                if (\is_string($text)) {
                    self::assertOnlyAllowedHtml($sanitizer->sanitize($text)->value);
                }
            });
        }
    }

    #[RequiresPhp('>= 8.4.0')]
    #[RequiresPhpExtension('dom')]
    public function testConfiguration(): void
    {
        $html = '<p class=a id=b>x <span class=c data-id=1 data-x=2>y</span> <a href=http://example.com>z</a><a href=/z>z</a></p>';

        $sanitizer = new HtmlSanitizer([...HtmlSanitizer::DEFAULT_TAGS, 'span' => ['class', 'data-id']]);
        self::assertSame(
            '<p>x <span class="c" data-id="1">y</span> <a href="http://example.com">z</a><a href="/z">z</a></p>',
            $sanitizer->sanitize($html)->value,
        );

        $sanitizer = new HtmlSanitizer(['a' => ['href']], ['class'], new UrlAllowlist(['https'], false));
        self::assertSame('x y <a>z</a><a>z</a>', $sanitizer->sanitize($html)->value);

        self::assertSame('x y zz', (new HtmlSanitizer([]))->sanitize($html)->value);
    }

    #[RequiresPhp('>= 8.4.0')]
    #[RequiresPhpExtension('dom')]
    #[DataProvider('forbiddenConfigurationProvider')]
    public function testForbiddenConfiguration(string $tag, string $attribute): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new HtmlSanitizer([$tag => [$attribute]]);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function forbiddenConfigurationProvider(): iterable
    {
        foreach (['script', 'style', 'iframe', 'svg', 'math', 'template', 'noscript', 'textarea', 'title', 'xmp', 'plaintext', 'meta', 'base', 'B', 'b>', '', "b\n"] as $tag) {
            yield 'tag ' . \json_encode($tag) => [$tag, 'title'];
        }
        foreach (['onclick', 'on', 'style', 'srcdoc', 'srcset', 'action', 'formaction', 'xlink:href', 'Title', 'a=b', '', "title\n"] as $attribute) {
            yield 'attribute ' . \json_encode($attribute) => ['p', $attribute];
        }
    }

    #[RequiresPhp('>= 8.4.0')]
    #[RequiresPhpExtension('dom')]
    #[DataProvider('tooComplexProvider')]
    public function testTooComplexHtmlIsRejectedQuickly(string $html): void
    {
        $start = \microtime(true);
        try {
            (new HtmlSanitizer())->sanitize($html);
            self::fail('The HTML was not rejected.');
        } catch (SanitizationFailed) {
            self::assertLessThan(1.0, \microtime(true) - $start);
        }
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function tooComplexProvider(): iterable
    {
        $openTags = '';
        for ($i = 0; $i < 500; ++$i) {
            $openTags .= '<b a' . $i . '>';
        }

        yield 'too long' => [\str_repeat('a', 100_001)];
        yield 'open formatting tags' => ['<p>' . $openTags . '</p>' . \str_repeat('<p>x', 1000)];
        yield 'long value' => ['<p><b title="' . \str_repeat('a', 50_000) . '"></p>' . \str_repeat('<p>x', 12_000)];
        yield 'long value of a link' => ['<p><a title="' . \str_repeat('a', 50_000) . '"></p>' . \str_repeat('<p>x', 12_000)];
        yield 'many attributes' => ['<p><b ' . \implode(' ', \range(1, 5000)) . '></p>' . \str_repeat('<p>x', 1000)];
        yield 'many tags without an end' => [\str_repeat('<b ', 33_000)];
        yield 'many quotes without an end' => [\str_repeat('<b x="', 16_000)];
    }

    #[RequiresPhp('>= 8.4.0')]
    #[RequiresPhpExtension('dom')]
    public function testLargeAndDeepHtml(): void
    {
        $article = '';
        for ($i = 0; \strlen($article) < 98_000; ++$i) {
            $article .= '<p><font color="#' . $i . '">Text ' . $i . '</font> with <b>bold</b>, <a href="/' . $i . '">link</a> and <code class="x">code</code></p>';
        }
        self::assertStringStartsWith(
            '<p>Text 0 with <b>bold</b>, <a href="/0">link</a> and <code>code</code></p><p>Text 1 with',
            (new HtmlSanitizer())->sanitize($article)->value,
        );

        // a link cannot contain another link
        self::assertSame(
            \str_repeat('<p><a href="/x">x</a></p>', 2000),
            (new HtmlSanitizer())->sanitize(\str_repeat('<p><a href=/x>x</a>', 2000))->value,
        );

        self::assertSame(
            \str_repeat('<div>', 5000) . 'x' . \str_repeat('</div>', 5000),
            (new HtmlSanitizer())->sanitize(\str_repeat('<div>', 5000) . 'x')->value,
        );
    }

    /**
     * The parser opens at most three identical tags and one link again, so this is not too complex.
     */
    #[RequiresPhp('>= 8.4.0')]
    #[RequiresPhpExtension('dom')]
    public function testForgottenEndTags(): void
    {
        $bold = $links = '';
        for ($i = 0; $i < 2000; ++$i) {
            $bold .= '<p><b>x';
            $links .= '<p><a href=/' . $i . '>x';
        }

        self::assertStringEndsWith('<p><b><b><b><b>x</b></b></b></b></p>', (new HtmlSanitizer())->sanitize($bold)->value);
        self::assertStringEndsWith('<a href="/1999">x</a></p>', (new HtmlSanitizer())->sanitize($links)->value);
    }

    #[RequiresPhp('>= 8.4.0')]
    #[RequiresPhpExtension('dom')]
    public function testLimitsCanBeChanged(): void
    {
        self::assertSame('aaaaa', (new HtmlSanitizer(maxBytes: 5))->sanitize('aaaaa')->value);

        $html = '<p><b title="' . \str_repeat('a', 1000) . '"></p>' . \str_repeat('<p>x', 100);
        self::assertStringEndsWith('x</b></p>', (new HtmlSanitizer())->sanitize($html)->value);

        $this->expectException(SanitizationFailed::class);
        (new HtmlSanitizer(maxMemory: 100_000))->sanitize($html);
    }

    /**
     * The complete result must have this form, so there is no place for another tag or attribute.
     */
    private static function assertOnlyAllowedHtml(string $html): void
    {
        $tags = \implode('|', \array_keys(HtmlSanitizer::DEFAULT_TAGS));
        $url = '(?:cite|href|src)="(?:(?:https?|mailto|tel):[^"<>]*+|[^":<>/?#]*+(?:[/?#][^"<>]*+)?+)"';
        $text = '(?:title|lang|dir|alt|width|height|colspan|rowspan|scope|start|reversed|value|datetime|class|data-id)="[^"<>]*+"';

        self::assertMatchesRegularExpression('~^(?:[^<>]++|<(?:' . $tags . ')(?: ' . $url . '| ' . $text . ')*+>|</(?:' . $tags . ')>)*+$~iD', $html);
    }
}
