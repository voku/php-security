<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Guard;

/**
 * For values which end up in HTTP or mail headers (CWE-93, CWE-113).
 */
final class HeaderValueGuard
{
    /**
     * @throws GuardViolation
     */
    public static function assertSafe(string $value): string
    {
        // all control characters besides tab, so also CR, LF and NUL
        if (\preg_match('/[\x00-\x08\x0A-\x1F\x7F]/', $value) !== 0) {
            throw new GuardViolation('The header value contains a control character.');
        }

        return $value;
    }
}
