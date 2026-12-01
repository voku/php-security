<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Detection\Rule;

use voku\helper\AntiXSS;
use voku\PhpSecurity\Detection\Confidence;
use voku\PhpSecurity\Detection\Pattern;
use voku\PhpSecurity\Detection\Rule;
use voku\PhpSecurity\Detection\Severity;

/**
 * XSS indicators (CWE-79), backed by voku/anti-xss.
 */
final class XssRule implements Rule
{
    public const string ID = 'XSS-001';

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
        // nothing below can become active markup, so skip the expensive check for plain words and numbers
        if (!Pattern::matches('/[<>&:%\\\\(=`+\/]/', $value)) {
            return false;
        }

        // fresh instance: AntiXSS keeps its "found" flag as state
        $antiXss = new AntiXSS();
        $antiXss->xss_clean($value);

        return $antiXss->isXssFound() === true;
    }
}
