<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Detection\Rule;

use voku\PhpSecurity\Detection\Confidence;
use voku\PhpSecurity\Detection\Pattern;
use voku\PhpSecurity\Detection\Rule;
use voku\PhpSecurity\Detection\Severity;

/**
 * SQL injection indicators (CWE-89). Parameterized queries are the protection, this is a defense-in-depth tripwire.
 *
 * Pattern collections are categorized by attack vector (tautology, union, stacked queries, time-based,
 * error-based, schema metadata, file/system, comments, and obfuscation) balanced to prevent false positives.
 */
final class SqlInjectionRule implements Rule
{
    public const string ID = 'SQL-001';

    /**
     * Tautology and boolean logic injection patterns.
     * e.g. ' OR '1'='1', ' OR 1=1--, ' OR 'x'='x', OR 1!=2, OR true
     *
     * @var list<string>
     */
    public const array TAUTOLOGY_PATTERNS = [
        // quote breakout followed by logical operator: ' OR x = y
        '/[\'"`]\s*+\)*+\s*+(?:or|and|xor|\|\||&&)\s*+(?:not\s++)?\(*+\s*+[\'"`]?\w{1,64}+[\'"`]?\s*+(?:=|<>|!=|<|>|\blike\b|\bis\b|\bin\b)/i',
        // quote breakout followed by scalar subquery or blind SQLi character extraction: ' OR (SELECT 1)=1, ' AND ASCII(SUBSTRING(...))
        '/[\'"`]\s*+\)*+\s*+(?:or|and|xor|\|\||&&)\s*+(?:\(?\s*+select\b|\b(?:ascii|ord|substr|substring|mid|length|char_length|coalesce|ifnull)\s*+\()/i',
        // numeric tautologies: OR 1=1, AND 1=1, OR 1!=2, OR 1<>2
        '/\b(?:or|and|xor)\s++\(*+\s*+(\d{1,10}+)\s*+(?:=|<>|!=|<=>|\blike\b)\s*+\d{1,10}+(?![\w.])/i',
        // quoted string tautologies: OR 'a'='a', AND '1'='1', OR "x"="x"
        '/\b(?:or|and|xor)\s++\(*+\s*+([\'"])[^\'"]{0,64}+\1\s*+(?:=|<>|!=|<|>|\blike\b)\s*+([\'"])[^\'"]{0,64}+\2/i',
        // quote/paren breakout boolean injections: ' OR true, ') OR true
        '/[\'"`]\s*+\)*+\s*+(?:or|and|xor|\|\||&&)\s++(?:not\s++)?(?:true|false)\b/i',
        // numeric prefix boolean bypass: e.g. 1 OR true, 1 AND false--
        '/\b\d{1,10}+\s++(?:or|and|xor)\s++(?:not\s++)?(?:true|false)\s*+(?:$|--|#|;|\))/i',
    ];

    /**
     * UNION based injection patterns (including MySQL scientific-notation token smushing like 1e0UNION SELECT).
     * e.g. UNION SELECT, UNION ALL SELECT, UNION (SELECT ...), 1e0UNION SELECT
     *
     * @var list<string>
     */
    public const array UNION_PATTERNS = [
        // UNION SELECT followed by column projection, null/numbers/functions, or terminating input
        '/(?:\b|\d+[eE]\d*)\s*+union\s++(?:(?>all|distinct)\s++)?\(?\s*+select(?:\s++(?:(?>all|distinct)\s++)?(?:null\b|[\d\'"@*(]|[\w.`]{1,64}+\s*+(?:,|\(|\bfrom\b))|\s*+$)/i',
    ];

    /**
     * Stacked query execution and DDL/DML injection.
     * e.g. '; DROP TABLE x, '; DELETE FROM, '; EXEC sp_executesql
     *
     * @var list<string>
     */
    public const array STACKED_QUERY_PATTERNS = [
        '/;\s*+(?:(?>drop|truncate|alter)\s++(?:table|database|user|schema)\b|delete\s++from\s++\w|insert\s++into\s++\w|update\s++\w{1,64}+\s++set\b|exec(?:ute)?\s*+(?:\(|(?:master|sp_|xp_)\w*)|shutdown\b)/i',
    ];

    /**
     * Time-based blind and heavy delay injection patterns.
     * e.g. SLEEP(5), BENCHMARK(1000000, MD5(1)), PG_SLEEP(5), WAITFOR DELAY '0:0:5'
     *
     * @var list<string>
     */
    public const array TIME_BLIND_PATTERNS = [
        '/(?:\b(?:and|or|xor|select|where)\b|[\'"=|])\s*\(?\s*(?:(?:pg_)?sleep|benchmark)\s*\(\s*\d/i',
        '/\bwaitfor\s+delay\s+[\'"]/i',
        '/\bwaitfor\s+time\s+[\'"]/i',
        '/\bdbms_lock\.sleep\s*\(\s*\d+/i',
        '/\bdbms_pipe\.receive_message\s*\(/i',
        '/\bget_lock\s*\(\s*[\'"]\w+[\'"],\s*\d+\)/i',
    ];

    /**
     * Error-based extraction injection patterns.
     * e.g. EXTRACTVALUE, UPDATEXML, EXP(~(...))
     *
     * @var list<string>
     */
    public const array ERROR_BASED_PATTERNS = [
        '/\b(?:extractvalue|updatexml)\s*\(\s*(?:\d|null|rand)/i',
        '/\bexp\s*\(\s*~\s*\(?\s*select/i',
        '/\bjson_keys\s*\(\s*\(?\s*select/i',
        '/\bctxsys\.drithsx\.sn\s*\(/i',
    ];

    /**
     * Schema, catalog and reconnaissance probing.
     * e.g. information_schema.tables, sys.tables, sqlite_master, pg_catalog
     *
     * @var list<string>
     */
    public const array SCHEMA_METADATA_PATTERNS = [
        '/\binformation_schema\s*\.\s*(?:tables|columns|schemata|views|routines)\b/i',
        '/\b(?:sys\.tables|sys\.sysobjects|sys\.databases)\b/i',
        '/\b(?:sqlite_master|sqlite_temp_master|sqlite_sequence)\b/i',
        '/\bpg_catalog\s*\.\s*(?:pg_tables|pg_user|pg_shadow)\b/i',
        '/(?:@@version|@@hostname|@@datadir)\b/i',
    ];

    /**
     * File input/output and system shell execution functions.
     * e.g. LOAD_FILE('/etc/passwd'), INTO OUTFILE, INTO DUMPFILE, xp_cmdshell
     *
     * @var list<string>
     */
    public const array FILE_SYSTEM_PATTERNS = [
        '/\bload_file\s*\(\s*[\'"0(c]/i',
        '/\binto\s+(?:out|dump)file\s+[\'"0]/i',
        '/\bxp_cmdshell\b/i',
    ];

    /**
     * Comment-operator injection & string termination.
     * e.g. admin'--, ' OR 1=1 #, '/*
     *
     * @var list<string>
     */
    public const array COMMENT_INJECTION_PATTERNS = [
        // possessive tail without "\n": the same matches as "[\s-]*$", but nothing to backtrack into
        '/[\'"]\s*+\)*+\s*+;?\s*+(?:--|#)(?:[^\S\n]|-)*+$/Dm',
        '/(?:^|[\s(])[\'"]\s*+(?:or|and|xor)\b[^\r\n;]{1,120}(?:--|#)(?:[^\S\n]|-)*+$/Dim',
    ];

    /**
     * Function evasion and obfuscated literal concatenation.
     * e.g. CHAR(114, 111, 111, 116), 0x726f6f74
     *
     * @var list<string>
     */
    public const array OBFUSCATION_PATTERNS = [
        '/\bchar\s*\(\s*\d+\s*(?:,\s*\d+\s*){2,}\)/i',
        '/\b(?:union\s+(?:all\s+|distinct\s+)?select|concat(?:_ws)?\s*\(|unhex\s*\(|into\s+(?:out|dump)file)\s+[^;]{0,60}0x[0-9a-fA-F]{4,}/i',
        '/0x[0-9a-fA-F]{6,}\s+\b(?:from|where|union|select)\b/i',
    ];

    /**
     * Aggregated list of all SQL injection patterns across all categories.
     *
     * @var list<string>
     */
    public const array ALL_PATTERNS = [
        ...self::TAUTOLOGY_PATTERNS,
        ...self::UNION_PATTERNS,
        ...self::STACKED_QUERY_PATTERNS,
        ...self::TIME_BLIND_PATTERNS,
        ...self::ERROR_BASED_PATTERNS,
        ...self::SCHEMA_METADATA_PATTERNS,
        ...self::FILE_SYSTEM_PATTERNS,
        ...self::COMMENT_INJECTION_PATTERNS,
        ...self::OBFUSCATION_PATTERNS,
    ];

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
        // PHP already decoded the request once, so one more time covers double encoding. Never loop here.
        $candidates = \array_unique([self::normalize($value), self::normalize(\rawurldecode($value))]);

        foreach ($candidates as $candidate) {
            if (!self::containsCandidateToken($candidate)) {
                continue;
            }

            foreach (self::ALL_PATTERNS as $pattern) {
                if (Pattern::matches($pattern, $candidate)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Fast short-circuit check to skip expensive regex sweeps when input contains no SQL injection tokens.
     */
    private static function containsCandidateToken(string $candidate): bool
    {
        // Quick byte check for characters commonly involved in SQLi
        if (\strpbrk($candidate, "'\"`;#-/*~@0123456789") !== false) {
            return true;
        }

        // Quick keyword substring check (case-insensitive)
        $lower = \strtolower($candidate);

        return \str_contains($lower, 'union')
            || \str_contains($lower, 'select')
            || \str_contains($lower, 'sleep')
            || \str_contains($lower, 'benchmark')
            || \str_contains($lower, 'waitfor')
            || \str_contains($lower, 'extractvalue')
            || \str_contains($lower, 'updatexml')
            || \str_contains($lower, 'information_schema')
            || \str_contains($lower, 'load_file')
            || \str_contains($lower, 'xp_cmdshell')
            || \str_contains($lower, 'sqlite_')
            || \str_contains($lower, 'pg_')
            || \str_contains($lower, 'sys.');
    }

    /**
     * Works on bytes: malformed UTF-8 must not disable the rule.
     */
    public static function normalize(string $value): string
    {
        // invisible separators (ZWSP..RLM, WORD JOINER, BOM, NBSP) and control characters
        $value = Pattern::replace('/\xE2\x80[\x8B-\x8F]|\xE2\x81\xA0|\xEF\xBB\xBF|\xC2\xA0|[\x00-\x1F\x7F]/', ' ', $value);
        // MySQL executes the content of /*!50000 ... */
        $value = Pattern::replace('~/\*!\d{0,6}~', ' ', $value);
        // "possessive" body: linear even for many unterminated comment starts
        $value = Pattern::replace('~/\*(?:[^*]|\*(?!/))*+(?:\*/|$)~', ' ', $value);
        $value = \str_replace('*/', ' ', $value);
        // a comment start keeps one blank of the dashes and blanks behind it ("-- - --" => "-- ", "-----" => "--- "),
        // otherwise every "--" in such a run is tried and padding with dashes makes the comment patterns fail
        $value = Pattern::replace('/(--(?>-?))[\s-]++/', '$1 ', $value);

        return Pattern::replace('/\s+/', ' ', $value);
    }
}
