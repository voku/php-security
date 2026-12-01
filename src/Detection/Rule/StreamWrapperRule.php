<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Detection\Rule;

use voku\PhpSecurity\Detection\Confidence;
use voku\PhpSecurity\Detection\Pattern;
use voku\PhpSecurity\Detection\Rule;
use voku\PhpSecurity\Detection\Severity;

/**
 * PHP stream wrappers which are typical for file inclusion and deserialization attacks (CWE-98).
 */
final class StreamWrapperRule implements Rule
{
    public const string ID = 'PHP-002';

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
        return Confidence::Heuristic;
    }

    #[\Override]
    public function matches(string $value): bool
    {
        if (\strpbrk($value, ':%') === false) {
            return false;
        }

        foreach (\array_unique([$value, \rawurldecode($value)]) as $candidate) {
            if (Pattern::matches(
                '~(?<![a-z0-9+.-])(?>phar|expect|glob|zip|ogg|rar|ssh2(?:\.[a-z]++)?|compress\.(?>zlib|bzip2|zstd))://|(?<![a-z0-9+.-])php://(?>filter|input|fd|memory|temp)|(?<![a-z0-9+.-])data://[a-z]++/~i',
                $candidate,
            )) {
                return true;
            }
        }

        return false;
    }
}
