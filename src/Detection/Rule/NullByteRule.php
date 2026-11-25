<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Detection\Rule;

use voku\PhpSecurity\Detection\Confidence;
use voku\PhpSecurity\Detection\Rule;
use voku\PhpSecurity\Detection\Severity;

/**
 * NUL bytes in text (CWE-158).
 */
final class NullByteRule implements Rule
{
    public const string ID = 'INPUT-001';

    #[\Override]
    public function id(): string
    {
        return self::ID;
    }

    #[\Override]
    public function severity(): Severity
    {
        return Severity::Critical;
    }

    #[\Override]
    public function confidence(): Confidence
    {
        return Confidence::Deterministic;
    }

    #[\Override]
    public function matches(string $value): bool
    {
        return \str_contains($value, "\0");
    }
}
