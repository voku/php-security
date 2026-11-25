<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Detection\Rule;

use voku\PhpSecurity\Detection\Confidence;
use voku\PhpSecurity\Detection\Pattern;
use voku\PhpSecurity\Detection\Rule;
use voku\PhpSecurity\Detection\Severity;

/**
 * C0 control characters besides tab, CR, LF and NUL (see NullByteRule).
 */
final class ControlCharacterRule implements Rule
{
    public const string ID = 'INPUT-003';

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
        return Confidence::Deterministic;
    }

    #[\Override]
    public function matches(string $value): bool
    {
        return Pattern::matches('/[\x01-\x08\x0B\x0C\x0E-\x1F\x7F]/', $value);
    }
}
