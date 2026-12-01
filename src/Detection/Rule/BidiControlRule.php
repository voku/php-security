<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Detection\Rule;

use voku\PhpSecurity\Detection\Confidence;
use voku\PhpSecurity\Detection\Pattern;
use voku\PhpSecurity\Detection\Rule;
use voku\PhpSecurity\Detection\Severity;

/**
 * Bidirectional overrides / isolates ("Trojan Source", CWE-1007). Legitimate in some right-to-left text.
 */
final class BidiControlRule implements Rule
{
    public const string ID = 'UNICODE-001';

    #[\Override]
    public function id(): string
    {
        return self::ID;
    }

    #[\Override]
    public function severity(): Severity
    {
        return Severity::Low;
    }

    #[\Override]
    public function confidence(): Confidence
    {
        return Confidence::Heuristic;
    }

    #[\Override]
    public function matches(string $value): bool
    {
        // U+202A-U+202E and U+2066-U+2069 as bytes, so that malformed UTF-8 elsewhere cannot hide them
        return Pattern::matches('/\xE2\x80[\xAA-\xAE]|\xE2\x81[\xA6-\xA9]/', $value);
    }
}
