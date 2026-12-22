<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Sanitization;

use voku\PhpSecurity\Detection\Pattern;

/**
 * Removes control characters (besides tab, CR, LF), bidi controls and marks, soft hyphens, zero-width fillers and tag
 * characters, which can hide ASCII text (e.g. instructions for an LLM).
 *
 * ZWJ / ZWNJ (U+200D / U+200C) and variation selectors are kept: emoji sequences, Persian, Indic and CJK scripts need them.
 * Tag characters are only kept in the flags of England, Scotland and Wales.
 */
final readonly class InvisibleCharacterSanitizer
{
    /** U+1F3F4, "gbeng", "gbsct" or "gbwls" as tag characters, and the end tag */
    private const string TAG_FLAG = '\x{1F3F4}\x{E0067}\x{E0062}(?:\x{E0065}\x{E006E}\x{E0067}|\x{E0073}\x{E0063}\x{E0074}|\x{E0077}\x{E006C}\x{E0073})\x{E007F}';

    private const string INVISIBLE = '[\x{00}-\x{08}\x{0B}\x{0C}\x{0E}-\x{1F}\x{7F}-\x{9F}\x{AD}\x{061C}\x{180E}\x{200B}\x{200E}\x{200F}'
        . '\x{202A}-\x{202E}\x{2060}-\x{2064}\x{2066}-\x{206F}\x{FEFF}\x{E0000}-\x{E007F}]';

    /**
     * @throws \InvalidArgumentException for malformed UTF-8, which cannot be repaired without guessing
     */
    public function sanitize(string $text): SanitizationResult
    {
        if (!Pattern::isValidUtf8($text)) {
            throw new \InvalidArgumentException('The text is not valid UTF-8.');
        }

        $clean = Pattern::replace(
            '/' . self::TAG_FLAG . '(*SKIP)(*FAIL)|' . self::INVISIBLE . '/u',
            '',
            $text,
        );

        return new SanitizationResult($clean, $clean !== $text);
    }
}
