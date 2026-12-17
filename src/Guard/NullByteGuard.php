<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Guard;

/**
 * PHP's own filesystem functions reject NUL bytes since 5.3.4 / 8.0. Databases, LDAP, C libraries and
 * other services behind your application may still truncate at the first one.
 */
final class NullByteGuard
{
    public static function contains(string $value): bool
    {
        return \str_contains($value, "\0");
    }

    /**
     * @throws GuardViolation
     */
    public static function assertNone(string $value): string
    {
        if (self::contains($value)) {
            throw new GuardViolation('The value contains a NUL byte.');
        }

        return $value;
    }

    /**
     * Checks keys and values, also of nested arrays and stdClass objects. Values are never changed.
     *
     * @param array<array-key, mixed> $values
     *
     * @throws GuardViolation
     */
    public static function assertNoneInArray(array $values, int $maxDepth = 32): void
    {
        if ($maxDepth < 1) {
            throw new GuardViolation('The array is nested too deeply.');
        }

        foreach ($values as $key => $value) {
            if (\is_string($key)) {
                self::assertNone($key);
            }
            if (\is_string($value)) {
                self::assertNone($value);
            } elseif (\is_array($value)) {
                self::assertNoneInArray($value, $maxDepth - 1);
            } elseif ($value instanceof \stdClass) {
                // json_decode() without "associative"
                self::assertNoneInArray(\get_object_vars($value), $maxDepth - 1);
            }
        }
    }
}
