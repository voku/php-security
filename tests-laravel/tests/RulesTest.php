<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Tests\Laravel;

use Illuminate\Contracts\Container\BindingResolutionException;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Validator;
use PHPUnit\Framework\Attributes\DataProvider;
use voku\PhpSecurity\Laravel\Rules\PlainText;
use voku\PhpSecurity\Laravel\Rules\SafeUpload;
use voku\PhpSecurity\Upload\ScanFailed;
use voku\PhpSecurity\Upload\ScanResult;
use voku\PhpSecurity\Upload\VirusScanner;

final class RulesTest extends LaravelTestCase
{
    private const string PNG = "\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01\x08\x06\0\0\0\x1f\x15\xc4\x89";

    #[DataProvider('provideUploads')]
    public function testUploads(string $name, string $content, ?string $message): void
    {
        $this->laravel()->instance(VirusScanner::class, new class () implements VirusScanner {
            public function scanFile(string $path): ScanResult
            {
                return \str_contains((string) \file_get_contents($path), 'inert-test-marker') ? ScanResult::infected('Test') : ScanResult::clean();
            }
        });

        self::assertSame($message, $this->firstError(UploadedFile::fake()->createWithContent($name, $content), SafeUpload::images(maxBytes: 4900)));
    }

    /**
     * @return iterable<string, array{string, string, string|null}>
     */
    public static function provideUploads(): iterable
    {
        yield 'image' => ['a.png', self::PNG, null];
        yield 'image in capitals' => ['A.PNG', self::PNG, null];
        yield 'malware' => ['a.png', self::PNG . 'inert-test-marker', 'The virus scanner found malware in the file for field.'];
        yield 'program with the name of an image' => ['a.png', "MZ\x90\0\x03\0\0\0", 'The file for field must be of the type jpg, jpeg, png, webp, gif.'];
        yield 'image with the name of a program' => ['a.png.exe', self::PNG, 'The file name for field does not match its content.'];
        yield 'svg' => ['a.svg', '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>', 'The file for field must be of the type jpg, jpeg, png, webp, gif.'];
        yield 'too large' => ['a.png', \str_pad(self::PNG, 4901, 'x'), 'The file for field must not be larger than 4.8 KB.'];
        yield 'empty' => ['a.png', '', 'The file for field is empty.'];
        yield 'control character in the name' => ["a\x01.png", self::PNG, 'The file name for field contains characters which are not allowed.'];
    }

    public function testOtherValuesAreNoUploads(): void
    {
        $rule = SafeUpload::images(1000)->withoutVirusScan();

        self::assertSame('The field must be an uploaded file.', $this->firstError('a.png', $rule));
        self::assertSame('The field must be an uploaded file.', $this->firstError(['a.png'], $rule));
        self::assertSame('The file for field did not arrive completely. Please try again.', $this->firstError(new UploadedFile('', 'a.png', null, \UPLOAD_ERR_PARTIAL), $rule));
        // not a file of this request
        self::assertSame('The field must be an uploaded file.', $this->firstError(new UploadedFile(__FILE__, 'a.png'), $rule));
    }

    public function testAFailedScanIsNoCleanFile(): void
    {
        Exceptions::fake();
        // nobody listens there
        $this->configure(['clamav' => ['address' => 'unix:///nowhere/clamd.ctl', 'timeout' => 1]]);

        self::assertSame(
            'The file for field could not be scanned for viruses. Please try again later.',
            $this->firstError(UploadedFile::fake()->createWithContent('a.png', self::PNG), SafeUpload::images(1000)),
        );
        Exceptions::assertReported(ScanFailed::class);
    }

    public function testWithoutAScannerTheApplicationHasToDecide(): void
    {
        $file = UploadedFile::fake()->createWithContent('a.png', self::PNG);
        self::assertNull($this->firstError($file, SafeUpload::images(1000)->withoutVirusScan()));

        $this->expectException(BindingResolutionException::class);
        $this->expectExceptionMessage('CLAMAV_ADDRESS');
        $this->firstError($file, SafeUpload::images(1000));
    }

    #[DataProvider('provideTexts')]
    public function testPlainText(mixed $value, ?string $message, PlainText $rule = new PlainText()): void
    {
        self::assertSame($message, $this->firstError($value, $rule));
    }

    /**
     * @return iterable<string, array{0: mixed, 1: string|null, 2?: PlainText}>
     */
    public static function provideTexts(): iterable
    {
        [$text, $invisible, $line, $markup] = [
            'The field must be a text.',
            'The field contains invisible characters.',
            'The field must not contain line breaks or tabs.',
            'The field must not contain HTML.',
        ];

        yield 'name' => ['Zoë O’Brien-Müller & Söhne', null];
        yield 'emoji with a joiner' => ['👨‍👩‍👧 ❤️', null];
        yield 'less than' => ['1 < 2 > 0, I <3 you', null];
        yield 'number' => [5, $text];
        yield 'list' => [['a'], $text];
        yield 'broken utf-8' => ["a\xff", $text];
        yield 'nul byte' => ["a\0b", $invisible];
        yield 'text in the other direction' => ["photo\u{202E}gpj.exe", $invisible];
        yield 'hidden instructions' => ["Hi\u{E0049}\u{E0067}", $invisible];
        yield 'emoji of several signs' => ['❤️‍🔥 👩🏽‍🚒 1️⃣ 🏳️‍🌈', null];
        yield 'persian and hindi with joiners' => ["می\u{200C}خواهم क्\u{200D}ष", null];
        yield 'variant of a kanji' => ["葛\u{E0100}城", null];
        yield 'instructions in variation selectors' => ["Mira\u{E0159}\u{E0157}\u{E015E}", $invisible];
        yield 'one variation selector after a letter' => ["Mi\u{E0159}ra", $invisible];
        yield 'instructions in joiners' => ["Mira\u{200D}\u{200C}\u{200C}\u{200D}", $invisible];
        yield 'instructions in alternating joiners' => ["Mira\u{FE0F}\u{200D}\u{FE0E}\u{200D}", $invisible];
        yield 'only a filler' => ["\u{3164}", $invisible];
        yield 'line break' => ["a\nb", $line];
        yield 'line separator' => ["a\u{2028}b", $line];
        yield 'tab' => ["a\tb", $line];
        yield 'lines' => ["a\r\n\tb", null, new PlainText(multiline: true)];
        yield 'escape sequence in lines' => ["a\n\x1b[2J", $invisible, new PlainText(multiline: true)];
        yield 'tag' => ['a <b>c', $markup];
        yield 'end tag' => ['</p', $markup];
        yield 'comment' => ['<!-- a', $markup];
        yield 'text about code' => ['Use <b> here', null, new PlainText(markup: true)];
    }

    public function testMessagesAreTranslated(): void
    {
        $this->laravel()->setLocale('de');

        self::assertSame('Field darf kein HTML enthalten.', $this->firstError('<b>', new PlainText()));
        self::assertSame(\array_keys($this->messages('en')), \array_keys($this->messages('de')));
        foreach (\voku\PhpSecurity\Upload\UploadRejection::cases() as $rejection) {
            self::assertArrayHasKey($rejection->value, $this->messages('en'));
        }
    }

    /**
     * @return array<array-key, mixed>
     */
    private function messages(string $locale): array
    {
        $messages = require __DIR__ . '/../../resources/laravel/lang/' . $locale . '/validation.php';
        self::assertIsArray($messages);

        return $messages;
    }

    private function firstError(mixed $value, PlainText|SafeUpload $rule): ?string
    {
        $errors = Validator::make(['field' => $value], ['field' => [$rule]])->errors();

        return $errors->isEmpty() ? null : $errors->first('field');
    }
}
