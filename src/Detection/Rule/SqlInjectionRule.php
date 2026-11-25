<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Detection\Rule;

use voku\PhpSecurity\Detection\Confidence;
use voku\PhpSecurity\Detection\Pattern;
use voku\PhpSecurity\Detection\Rule;
use voku\PhpSecurity\Detection\Severity;

/**
 * SQL injection indicators (CWE-89). Parameterized queries are the protection, this is only a tripwire.
 */
final class SqlInjectionRule implements Rule
{
    public const string ID = 'SQL-001';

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
        // UNION SELECT followed by something that looks like a column list, not "union select committee"
        '/\bunion\s+(?:(?:all|distinct)\s+)?\(?\s*select\s+(?:(?:all|distinct)\s+)?(?:null\b|[\d\'"@*(]|[\w.`]{1,64}\s*(?:,|\(|\bfrom\b))/i',
        // ' OR x = y
        '/[\'"`]\s*\)*\s*(?:or|and|xor|\|\||&&)\s*(?:not\s+)?\(*\s*[\'"`]?\w{1,64}[\'"`]?\s*(?:=|<>|!=|<|>|\blike\b|\bis\b|\bin\b)/i',
        // OR 1=1
        '/\b(?:or|and|xor)\s+\(*\s*(\d{1,10})\s*(?:=|<>|!=|<=>|\blike\b)\s*\d{1,10}(?![\w.])/i',
        // OR 'a'='a
        '/\b(?:or|and|xor)\s+\(*\s*([\'"])[^\'"]{0,64}\1\s*(?:=|<>|!=|<|>|\blike\b)\s*[\'"]/i',
        // admin'--
        '/[\'"]\s*\)*\s*;?\s*(?:--|#)[\s-]*$/D',
        // '; DROP TABLE x
        '/;\s*(?:(?:drop|truncate|alter)\s+(?:table|database|user)\b|delete\s+from\s+\w|insert\s+into\s+\w|update\s+\w{1,64}\s+set\b|exec(?:ute)?\s+(?:master\b|xp_))/i',
        // time based and data exfiltration
        '/(?:\b(?:and|or|xor|select|where)\b|[\'"=|])\s*\(?\s*(?:(?:pg_)?sleep|benchmark)\s*\(\s*\d/i',
        '/\bwaitfor\s+delay\s+[\'"]/i',
        '/\b(?:extractvalue|updatexml)\s*\(\s*(?:\d|null|rand)/i',
        '/\binformation_schema\s*\.\s*\w/i',
        '/\bload_file\s*\(\s*[\'"0(c]/i',
        '/\binto\s+(?:out|dump)file\s+[\'"0]/i',
    ];

    #[\Override]
    public function matches(string $value): bool
    {
        // PHP already decoded the request once, so one more time covers double encoding. Never loop here.
        foreach (\array_unique([self::normalize($value), self::normalize(\rawurldecode($value))]) as $candidate) {
            foreach (self::PATTERNS as $pattern) {
                if (Pattern::matches($pattern, $candidate)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Works on bytes: malformed UTF-8 must not disable the rule.
     */
    private static function normalize(string $value): string
    {
        // invisible separators (ZWSP..RLM, WORD JOINER, BOM, NBSP) and control characters
        $value = Pattern::replace('/\xE2\x80[\x8B-\x8F]|\xE2\x81\xA0|\xEF\xBB\xBF|\xC2\xA0|[\x00-\x1F\x7F]/', ' ', $value);
        // MySQL executes the content of /*!50000 ... */
        $value = Pattern::replace('~/\*!\d{0,6}~', ' ', $value);
        // "possessive" body: linear even for many unterminated comment starts
        $value = Pattern::replace('~/\*(?:[^*]|\*(?!/))*+(?:\*/|$)~', ' ', $value);
        $value = \str_replace('*/', ' ', $value);

        return Pattern::replace('/\s+/', ' ', $value);
    }
}
