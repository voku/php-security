<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Detection\Rule;

use voku\PhpSecurity\Detection\Confidence;
use voku\PhpSecurity\Detection\Pattern;
use voku\PhpSecurity\Detection\Rule;
use voku\PhpSecurity\Detection\Severity;

/**
 * Serialized PHP objects, i.e. unserialize() gadget payloads (CWE-502).
 */
final class SerializedObjectRule implements Rule
{
    public const string ID = 'PHP-001';

    #[\Override]
    public function id(): string
    {
        return self::ID;
    }

    #[\Override]
    public function severity(): Severity
    {
        return Severity::High;
    }

    #[\Override]
    public function confidence(): Confidence
    {
        return Confidence::Heuristic;
    }

    #[\Override]
    public function matches(string $value): bool
    {
        if (\strpbrk($value, ':{%') === false) {
            return false;
        }

        foreach (\array_unique([$value, \rawurldecode($value)]) as $candidate) {
            if (Pattern::matches('/(?:^|[;{\s"\'])[OC]:\+?\d{1,6}+:"[^"]{1,255}+":\+?\d{1,9}+:\{/', $candidate)) {
                return true;
            }
        }

        return false;
    }
}
