<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Detection\Rule;

use voku\PhpSecurity\Detection\Confidence;
use voku\PhpSecurity\Detection\Pattern;
use voku\PhpSecurity\Detection\Rule;
use voku\PhpSecurity\Detection\Severity;

/**
 * Server-Side Template Injection (SSTI) indicators (CWE-1336).
 * Catches Twig, Smarty, Jinja, Blade, and Java EL template expression probes.
 */
final class TemplateInjectionRule implements Rule
{
    public const string ID = 'SSTI-001';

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
        // Twig / Jinja expression evaluations like {{7*7}}, {{_self.env}}, or Python MRO/class traversal
        // (the search stops at the next "{{", which starts its own search: many "{" do not search the same text again)
        '/\{\{(?>(?:(?!\{\{)[^}]){0,120}(?:__class__|__mro__|__subclasses__|__globals__|__builtins__)|\s*+(?:\d++\s*+[\*\+\-\/]\s*+\d++|[\'"]\d++[\'"]\s*+\*\s*+\d++|_self\b|dump\s*+\(|app\.|config\.|request\.))/i',
        // Smarty dangerous tags like {php}...{/php}, {include_php file="..."}, {eval var=...}
        '/\{\s*+(?:php\s*+\}|include_php\s++[^}]{1,200}+\}|eval\s++var\s*+=[^}]{1,200}+\})/i',
        // Java EL expressions like ${7*7} or ${T('java...')} or ${T(java...)}
        '/\$\{\s*+(?:\d++\s*+[\*\+\-\/]\s*+\d++|T\s*+\(|new\s++java\b|\w++\.class\b)/i',
        // ASP / ERB tags <%= 7*7 %>
        '/<%=\s*+\d++\s*+[\*\+\-\/]\s*+\d++\s*+%>/i',
    ];

    #[\Override]
    public function matches(string $value): bool
    {
        if (\strpbrk($value, '{<%') === false) {
            return false;
        }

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
