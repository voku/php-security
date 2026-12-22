<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use voku\helper\AntiXSS;
use voku\PhpSecurity\Guard\GuardViolation;
use voku\PhpSecurity\Guard\HeaderValueGuard;
use voku\PhpSecurity\Guard\NullByteGuard;
use voku\PhpSecurity\Guard\PathGuard;
use voku\PhpSecurity\Sanitization\InvisibleCharacterSanitizer;
use voku\PhpSecurity\Sanitization\XssSanitizer;

final class GuardAndSanitizerTest extends TestCase
{
    private string $directory = '';

    protected function setUp(): void
    {
        $this->directory = \sys_get_temp_dir() . '/php-security-' . \bin2hex(\random_bytes(8));
        \mkdir($this->directory . '/app/sub', 0700, true);
        \mkdir($this->directory . '/app-secret', 0700);
        \file_put_contents($this->directory . '/app/sub/file.txt', 'x');
        \file_put_contents($this->directory . '/app-secret/file.txt', 'x');
        \symlink($this->directory . '/app-secret', $this->directory . '/app/link');
    }

    protected function tearDown(): void
    {
        \unlink($this->directory . '/app/link');
        \unlink($this->directory . '/app-secret/file.txt');
        \unlink($this->directory . '/app/sub/file.txt');
        \rmdir($this->directory . '/app/sub');
        \rmdir($this->directory . '/app');
        \rmdir($this->directory . '/app-secret');
        \rmdir($this->directory);
    }

    public function testNullByteGuard(): void
    {
        self::assertSame('file.txt', NullByteGuard::assertNone('file.txt'));
        self::assertTrue(NullByteGuard::contains("\0"));
        self::assertFalse(NullByteGuard::contains('0'));
        NullByteGuard::assertNoneInArray(['a' => ['b', 1, null]]);

        $this->expectException(GuardViolation::class);
        NullByteGuard::assertNone("file.php\0.jpg");
    }

    /**
     * @param array<array-key, mixed> $values
     */
    #[DataProvider('provideNullByteArrays')]
    public function testNullByteGuardForArrays(array $values): void
    {
        $this->expectException(GuardViolation::class);
        NullByteGuard::assertNoneInArray($values, 3);
    }

    /**
     * @return iterable<string, array{array<array-key, mixed>}>
     */
    public static function provideNullByteArrays(): iterable
    {
        yield 'value' => [['a' => ['b' => "\0"]]];
        yield 'key' => [['a' => ["\0" => 'b']]];
        yield 'too deep' => [[[[['x']]]]];
        yield 'value in decoded JSON object' => [['user' => \json_decode('{"name": "a\\u0000b"}')]];
        yield 'key in decoded JSON object' => [[\json_decode('{"user": {"a\\u0000b": 1}}')]];
        yield 'too deep with objects' => [[\json_decode('{"a": {"b": {"c": 1}}}')]];
    }

    #[DataProvider('provideBadHeaderValues')]
    public function testHeaderValueGuard(string $value): void
    {
        self::assertSame("ok\tvalue ä", HeaderValueGuard::assertSafe("ok\tvalue ä"));

        $this->expectException(GuardViolation::class);
        HeaderValueGuard::assertSafe($value);
    }

    /**
     * @return iterable<array{string}>
     */
    public static function provideBadHeaderValues(): iterable
    {
        foreach (["a\r\nSet-Cookie: x=1", "a\nb", "a\n", "a\rb", "a\0b", "a\x7Fb"] as $value) {
            yield [$value];
        }
    }

    public function testPathGuardAllowsFilesInside(): void
    {
        $base = $this->directory . '/app';
        $expected = \realpath($base . '/sub/file.txt');

        self::assertSame($expected, PathGuard::resolveInside($base, 'sub/file.txt'));
        self::assertSame($expected, PathGuard::resolveInside($base, 'sub/../sub/file.txt'));
        self::assertSame($expected, PathGuard::resolveInside($base, '/sub/file.txt'));
        self::assertSame(\realpath($base), PathGuard::resolveInside($base, '.'));
    }

    public function testPathGuardThrowsWhenBaseDirectoryDoesNotExist(): void
    {
        $this->expectException(\LogicException::class);
        $this->expectExceptionMessage('The base directory does not exist.');

        PathGuard::resolveInside($this->directory . '/nonexistent-directory', 'file.txt');
    }

    public function testPathGuardThrowsWhenPathIsEmpty(): void
    {
        $this->expectException(GuardViolation::class);
        $this->expectExceptionMessage('The path is empty.');

        PathGuard::resolveInside($this->directory . '/app', '');
    }

    public function testPathGuardThrowsWhenPathIsOutsideBase(): void
    {
        $this->expectException(GuardViolation::class);
        $this->expectExceptionMessage('The path is outside of the base directory.');

        PathGuard::resolveInside($this->directory . '/app', '../app-secret/file.txt');
    }

    #[DataProvider('provideBadPaths')]
    public function testPathGuardRejects(string $path): void
    {
        $this->expectException(GuardViolation::class);
        PathGuard::resolveInside($this->directory . '/app', $path);
    }

    /**
     * @return iterable<array{string}>
     */
    public static function provideBadPaths(): iterable
    {
        foreach (['', '..', '../app-secret/file.txt', 'link/file.txt', 'sub/../../app-secret', "sub/file.txt\0", 'missing', '/etc/passwd', 'php://filter/resource=sub/file.txt'] as $path) {
            yield [$path];
        }
    }

    public function testXssSanitizer(): void
    {
        $sanitizer = new XssSanitizer();
        $bad = $sanitizer->sanitize('<b>Hi</b><script>alert(1)</script>');
        $good = $sanitizer->sanitize('<b>Hi</b>');

        self::assertTrue($bad->wasModified);
        self::assertStringNotContainsString('<script', $bad->value);
        self::assertStringContainsString('<b>Hi</b>', $bad->value);
        self::assertFalse($good->wasModified);
        self::assertSame('<b>Hi</b>', $good->value);
    }

    public function testXssSanitizerCanBeConfigured(): void
    {
        $html = '<div style="color:red">x</div>';
        $sanitizer = new XssSanitizer(static fn (): AntiXSS => (new AntiXSS())->removeEvilAttributes(['style']));

        self::assertSame($html, $sanitizer->sanitize($html)->value);
        self::assertNotSame($html, (new XssSanitizer())->sanitize($html)->value);

        $sanitizerDynamic = new XssSanitizer();
        $sanitizerDynamic->removeEvilAttributes(['style']);
        self::assertSame($html, $sanitizerDynamic->sanitize($html)->value);
    }

    public function testInvisibleCharacters(): void
    {
        $sanitizer = new InvisibleCharacterSanitizer();

        self::assertSame('abcd', $sanitizer->sanitize("a\0b\u{202E}c\u{FEFF}\u{200B}\x07d")->value);
        // marks for the direction, soft hyphen, and "hi" as tag characters: alone and behind a flag
        self::assertSame('ab', $sanitizer->sanitize("a\u{200E}\u{200F}\u{061C}\u{AD}\u{180E}b")->value);
        self::assertSame('ab', $sanitizer->sanitize("a\u{E0001}\u{E0068}\u{E0069}\u{E007F}b")->value);
        self::assertSame("\u{1F3F4}", $sanitizer->sanitize("\u{1F3F4}\u{E0068}\u{E0069}\u{E007F}")->value);
        $wales = "\u{1F3F4}\u{E0067}\u{E0062}\u{E0077}\u{E006C}\u{E0073}\u{E007F}";
        self::assertSame($wales, $sanitizer->sanitize($wales . "\u{E0068}\u{E0069}")->value);
        foreach ([$wales, "\u{2764}\u{FE0F}", "a\tb\r\n", '👨‍👩‍👧', 'می‌خواهم', 'ä€😀'] as $text) {
            self::assertFalse($sanitizer->sanitize($text)->wasModified, $text);
        }

        $this->expectException(\InvalidArgumentException::class);
        $sanitizer->sanitize("\xFF");
    }
    public function testXssSanitizerUsesFreshStateForEachInput(): void
    {
        $sanitizer = new XssSanitizer();
        self::assertFalse($sanitizer->isXssFound());
        self::assertTrue($sanitizer->sanitize('<script>example</script>')->wasModified);
        self::assertTrue($sanitizer->isXssFound());
        self::assertFalse($sanitizer->sanitize('ordinary text')->wasModified);
        self::assertFalse($sanitizer->isXssFound());
    }

    public function testXssSanitizerAppliesAllowedAttributesToCustomFactory(): void
    {
        $sanitizer = new XssSanitizer(static fn (): AntiXSS => new AntiXSS());
        $sanitizer->removeEvilAttributes(['style']);

        self::assertStringContainsString('style="color:red"', $sanitizer->sanitize('<p style="color:red">Text</p>')->value);
    }

}
