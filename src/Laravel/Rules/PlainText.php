<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Laravel\Rules;

use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Translation\PotentiallyTranslatedString;
use voku\PhpSecurity\Detection\Pattern;
use voku\PhpSecurity\Sanitization\InvisibleCharacterSanitizer;

/**
 * For a name, a title or a message: valid UTF-8 without control characters, hidden characters and HTML.
 *
 * This is no replacement for escaping: the text can still contain quotes, "&" or "javascript:". Blade escapes with {{ }}.
 */
final readonly class PlainText implements ValidationRule
{
    /**
     * @param bool $multiline allow line breaks and tabs
     * @param bool $markup    allow "<" in front of a letter, "/", "!" or "?", e.g. where people write about code
     */
    public function __construct(
        private bool $multiline = false,
        private bool $markup = false,
    ) {
    }

    /**
     * @param \Closure(string, ?string=): PotentiallyTranslatedString $fail
     */
    #[\Override]
    public function validate(string $attribute, mixed $value, \Closure $fail): void
    {
        $problem = $this->problem($value);
        if ($problem !== null) {
            $fail('php-security::validation.' . $problem)->translate();
        }
    }

    private function problem(mixed $value): ?string
    {
        return match (true) {
            !\is_string($value), !Pattern::isValidUtf8($value) => 'text',
            // before the invisible characters: "\v" and "\f" are line breaks, too
            !$this->multiline && Pattern::matches('/\R|\t/u', $value) => 'single_line',
            (new InvisibleCharacterSanitizer())->sanitize($value)->wasModified => 'invisible',
            // only then a browser starts to read a tag: "1 < 2" and "<3" are text
            !$this->markup && Pattern::matches('~<[a-z/!?]~i', $value) => 'markup',
            default => null,
        };
    }
}
