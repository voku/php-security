<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Sanitization;

use voku\PhpSecurity\Detection\Pattern;

/**
 * Removes control characters (besides tab, CR, LF), bidi controls and zero-width fillers.
 *
 * ZWJ / ZWNJ (U+200D / U+200C) are kept: emoji sequences, Persian and Indic scripts need them.
 */
final readonly class InvisibleCharacterSanitizer
{
    /**
     * @throws \InvalidArgumentException for malformed UTF-8, which cannot be repaired without guessing
     */
    public function sanitize(string $text): SanitizationResult
    {
        if (!Pattern::isValidUtf8($text)) {
            throw new \InvalidArgumentException('The text is not valid UTF-8.');
        }

        $clean = Pattern::replace(
            '/[\x{00}-\x{08}\x{0B}\x{0C}\x{0E}-\x{1F}\x{7F}-\x{9F}\x{200B}\x{202A}-\x{202E}\x{2060}-\x{2064}\x{2066}-\x{206F}\x{FEFF}]/u',
            '',
            $text,
        );

        return new SanitizationResult($clean, $clean !== $text);
    }
}
