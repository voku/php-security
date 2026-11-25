<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Detection\Rule;

use voku\PhpSecurity\Detection\Confidence;
use voku\PhpSecurity\Detection\Pattern;
use voku\PhpSecurity\Detection\Rule;
use voku\PhpSecurity\Detection\Severity;

/**
 * Malformed UTF-8.
 */
final class InvalidUtf8Rule implements Rule
{
    public const string ID = 'INPUT-002';

    #[\Override]
    public function id(): string
    {
        return self::ID;
    }

    #[\Override]
    public function severity(): Severity
    {
        return Severity::Medium;
    }

    #[\Override]
    public function confidence(): Confidence
    {
        return Confidence::Deterministic;
    }

    #[\Override]
    public function matches(string $value): bool
    {
        return !Pattern::isValidUtf8($value);
    }
}
