<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Detection\Rule;

use voku\PhpSecurity\Detection\Confidence;
use voku\PhpSecurity\Detection\Pattern;
use voku\PhpSecurity\Detection\Rule;
use voku\PhpSecurity\Detection\Severity;

/**
 * Command injection and Remote Code Execution (RCE) indicators (CWE-78, CWE-88).
 */
final class CommandInjectionRule implements Rule
{
    public const string ID = 'CMD-001';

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
        return Confidence::Heuristic;
    }

    private const array PATTERNS = [
        // Semicolon, pipe, or ampersand followed by common command invocations (also supports $IFS bypasses)
        '~(?:;|&&|\|)(?:\s|\$IFS)*(?:cat(?:\s|\$IFS)+\/|ls(?:\s|\$IFS)+-[a-zA-Z]|uname(?:\s|\$IFS)+-|curl(?:\s|\$IFS)+https?:|wget(?:\s|\$IFS)+https?:|nc(?:\s|\$IFS)+-|bash(?:\s|\$IFS)+-i|sh(?:\s|\$IFS)+-c)~i',
        // "id" and "whoami" chained with ; or && (avoids query/cookie "; id=1" and prose "; id must be")
        '~(?:;|&&)(?:\s|\$IFS)*(?:id|whoami)(?:(?:\s|\$IFS)+(?:-[a-zA-Z]|[;&><])|\s*$)~i',
        // Pipe to "id" or "whoami" (avoids Markdown tables like "| id | name |")
        '~\|(?:\s|\$IFS)*(?:id|whoami)(?:(?:\s|\$IFS)+-[a-zA-Z]|\s*$)~i',
        // Command substitution via $(...)
        '~\$\(\s*(?:cat\b|ls\b|id\b|whoami\b|uname\b|curl\b|wget\b|nc\b|bash\b|sh\b)[^)]*\)~i',
        // Backtick command execution
        '/`\s*(?:(?:cat|ls|curl|wget|nc|bash|sh|uname)(?:\s|\$IFS)+[^`]+|whoami|id\s+-[ugna])`/i',
        // PowerShell encoded command execution
        '~\bpowershell(?:\.exe)?\s+(?:-[eE](?:nc(?:odedcommand)?)?)\s+[A-Za-z0-9+/=]{4,}~i',
        // Reverse shell invocations
        '~\b(?:bash|sh)\s+-i\s+>&?\s*\/dev\/tcp\/\d+~i',
        // Script language one-liner executions
        '~\b(?:python\d?|perl|ruby|php)\s+-(?:r|e|c)\s+[\'"][^\'"]*(?:system|exec|passthru|shell_exec|base64_decode)~i',
    ];

    /**
     * Checked before newline-collapsing normalization so \nwhoami / \rcat /etc/passwd cannot hide behind newlines.
     *
     * One line break is enough and the blanks are possessive: a repeated group of line breaks needed quadratic time
     * (JIT stack limit, or minutes without JIT) for a value which only consists of line breaks.
     */
    private const string NEWLINE_COMMAND_PATTERN = '~[\r\n][ \t]*+(?:cat[ \t]+\/|bash[ \t]+-i|sh[ \t]+-c|curl[ \t]+https?:|wget[ \t]+https?:|(?:id(?:[ \t]+-[ugna])?|whoami)[ \t]*+(?:\r|\n|$))~i';

    #[\Override]
    public function matches(string $value): bool
    {
        if (!self::containsCandidateToken($value)) {
            return false;
        }

        $decoded = \rawurldecode($value);
        foreach (\array_unique([$value, $decoded]) as $rawCandidate) {
            if (Pattern::matches(self::NEWLINE_COMMAND_PATTERN, self::replaceIfs($rawCandidate))) {
                return true;
            }
        }

        foreach (\array_unique([self::normalize($value), self::normalize($decoded)]) as $candidate) {
            foreach (self::PATTERNS as $pattern) {
                if (Pattern::matches($pattern, $candidate)) {
                    return true;
                }
            }
        }

        return false;
    }

    private static function containsCandidateToken(string $value): bool
    {
        if (\strpbrk($value, ";|&`\$\r\n%") !== false) {
            return true;
        }

        $lower = \strtolower($value);

        return \str_contains($lower, 'powershell')
            || \str_contains($lower, 'bash')
            || \str_contains($lower, 'sh ')
            || \str_contains($lower, 'python')
            || \str_contains($lower, 'perl')
            || \str_contains($lower, 'ruby')
            || \str_contains($lower, 'php');
    }

    private static function replaceIfs(string $value): string
    {
        if (!\str_contains($value, '$IFS') && !\str_contains($value, '${IFS}')) {
            return $value;
        }

        return Pattern::replace('/\$\{IFS\}|\$IFS(?![A-Za-z0-9_])/', ' ', $value);
    }

    private static function normalize(string $value): string
    {
        // normalize $IFS / ${IFS} word-splitting bypasses, control characters, ZWSP, and BOM
        $value = self::replaceIfs($value);
        $value = Pattern::replace('/\xE2\x80[\x8B-\x8F]|\xE2\x81\xA0|\xEF\xBB\xBF|\xC2\xA0|[\x00-\x1F\x7F]/', ' ', $value);

        return Pattern::replace('/\s+/', ' ', $value);
    }
}
