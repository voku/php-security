<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Detection;

use ItpContext\Attribute\Rule as ArchitectureRule;
use voku\PhpSecurity\Architecture\ArchitectureRules;

/**
 * preg_* helpers which never turn a PCRE error (backtrack limit, ...) into "no match".
 *
 * @internal
 */
#[ArchitectureRule(ArchitectureRules::SecurityFailuresStayVisible)]
final class Pattern
{
    /**
     * @param non-empty-string $pattern
     */
    public static function matches(string $pattern, string $subject): bool
    {
        $result = @\preg_match($pattern, $subject);
        if ($result === false) {
            throw new PatternFailed('Pattern could not be evaluated: ' . \preg_last_error_msg());
        }

        return $result === 1;
    }

    /**
     * @param non-empty-string $pattern
     */
    public static function replace(string $pattern, string $replacement, string $subject): string
    {
        $result = @\preg_replace($pattern, $replacement, $subject);
        if ($result === null) {
            throw new PatternFailed('Pattern could not be evaluated: ' . \preg_last_error_msg());
        }

        return $result;
    }

    public static function isValidUtf8(string $value): bool
    {
        // no helper here: false *is* the answer for malformed UTF-8
        return \preg_match('//u', $value) === 1;
    }
}
