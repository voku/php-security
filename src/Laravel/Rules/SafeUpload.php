<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Laravel\Rules;

use Illuminate\Container\Container;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Http\UploadedFile;
use Illuminate\Translation\PotentiallyTranslatedString;
use voku\PhpSecurity\Upload\ScanFailed;
use voku\PhpSecurity\Upload\UploadRejection;
use voku\PhpSecurity\Upload\UploadValidator;
use voku\PhpSecurity\Upload\VirusScanner;

/**
 * Size, name, type (from the content) and viruses of an uploaded file. Without a scanner it fails: a scan is only left out if you say so.
 *
 *     'photo' => ['required', SafeUpload::images(maxBytes: 5_000_000)],
 *
 * If your application only gets encrypted files, there is nothing to find for a scanner: check them where they are decrypted.
 */
final readonly class SafeUpload implements ValidationRule
{
    /**
     * @param non-empty-array<string, non-empty-list<string>> $allowedTypes media type => extensions, e.g. ['image/jpeg' => ['jpg', 'jpeg']]
     */
    public function __construct(
        private array $allowedTypes,
        private int $maxBytes,
        private bool $withVirusScan = true,
    ) {
    }

    /**
     * What every browser can show. Not SVG: it can contain scripts.
     */
    public static function images(int $maxBytes): self
    {
        return new self([
            'image/jpeg' => ['jpg', 'jpeg'],
            'image/png' => ['png'],
            'image/webp' => ['webp'],
            'image/gif' => ['gif'],
        ], $maxBytes);
    }

    public function withoutVirusScan(): self
    {
        return new self($this->allowedTypes, $this->maxBytes, false);
    }

    /**
     * @param \Closure(string, ?string=): PotentiallyTranslatedString $fail
     */
    #[\Override]
    public function validate(string $attribute, mixed $value, \Closure $fail): void
    {
        $problem = $value instanceof UploadedFile ? $this->check($value) : UploadRejection::Malformed->value;
        if ($problem !== null) {
            $fail('php-security::validation.' . $problem)->translate([
                'max' => self::size($this->maxBytes),
                'types' => \implode(', ', \array_unique(\array_merge(...\array_values($this->allowedTypes)))),
            ]);
        }
    }

    /**
     * Not Number::fileSize(): it needs ext-intl.
     */
    private static function size(int $bytes): string
    {
        $units = ['B', 'KB', 'MB', 'GB', 'TB'];
        $power = \min((int) \log(\max($bytes, 1), 1024), \count($units) - 1);

        return \round($bytes / 1024 ** $power, 1) . ' ' . $units[$power];
    }

    private function check(UploadedFile $file): ?string
    {
        $container = Container::getInstance();
        $validator = new UploadValidator(
            $this->allowedTypes,
            $this->maxBytes,
            $this->withVirusScan ? $container->make(VirusScanner::class) : null,
            // the same check with is_uploaded_file(), but it also knows the files of your tests
            static fn (): bool => $file->isValid(),
        );

        try {
            return $validator->validate([
                'error' => $file->getError(),
                'tmp_name' => $file->getPathname(),
                'name' => $file->getClientOriginalName(),
            ])?->value;
        } catch (ScanFailed $exception) {
            $container->make(ExceptionHandler::class)->report($exception);

            return 'not_scanned';
        }
    }
}
