<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Detection\Rule;

use voku\PhpSecurity\Detection\Confidence;
use voku\PhpSecurity\Detection\Pattern;
use voku\PhpSecurity\Detection\Rule;
use voku\PhpSecurity\Detection\Severity;

/**
 * Path traversal indicators (CWE-22).
 */
final class PathTraversalRule implements Rule
{
    public const string ID = 'PATH-001';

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

    private const array PATTERNS = [
        // two or more parent directory steps, also "....//" style filter evasion
        '~(?>(?:\.\.[\\\\/]++){2}|(?:\.{4}[\\\\/]{2}))~',
        // one step is only suspicious together with an interesting target
        '~\.\.[\\\\/](?>[\w.\\\\/-]{0,200}[\\\\/])?(?:etc[\\\\/](?:passwd|shadow|hosts)|proc[\\\\/]self|win\.ini|boot\.ini|\.env|\.git|\.htaccess|\.ssh)~i',
        '~^(?:file://)?/(?:etc/(?:passwd|shadow)|proc/self/(?:environ|fd|cmdline|maps))~i',
        // overlong UTF-8 and IIS style encodings of "/" and "\" after a ".."
        '~\.\.(?>%(?:25)?(?:2f|5c|c0%af|c1%9c|u2215|u2216)|\xC0\xAF|\xC1\x9C)~i',
    ];

    #[\Override]
    public function matches(string $value): bool
    {
        // Fast pre-filter: skip regex engine for ordinary inputs without dot sequences, encodings, or Unix sensitive paths
        if (!\str_contains($value, '..')
            && !\str_contains($value, '%2')
            && !\str_contains($value, '%c')
            && !\str_contains($value, '%C')
            && !\str_contains(\strtolower($value), '/etc/')
            && !\str_contains(\strtolower($value), '/proc/')
        ) {
            return false;
        }

        // PHP already decoded the request once, so one more time covers double encoding. Never loop here.
        foreach (\array_unique([$value, \rawurldecode($value)]) as $candidate) {
            foreach (self::PATTERNS as $pattern) {
                if (Pattern::matches($pattern, $candidate)) {
                    return true;
                }
            }
        }

        return false;
    }
}
