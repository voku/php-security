<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Sanitization;

/**
 * Masks sensitive information (passwords, tokens, secrets, API keys, credentials, financial details)
 * across strings, structured arrays, XML, JSON, URL query strings, HTTP headers, and print_r dumps.
 *
 * String masking is best effort; prefer structured arrays and avoid logging secrets.
 */
final readonly class DataMasker
{
    /**
     * Default credential and secret keys.
     *
     * @var list<non-empty-string>
     */
    public const array DEFAULT_CREDENTIAL_KEYS = [
        'UNICODEPWD',
        'PASSWORD',
        'PASSPHRASE',
        'PASSWD',
        'PWD',
        'SECRET',
        'API_KEY',
        'APIKEY',
        'TOKEN',
        'PASS',
        'AUTH',
        'PRIVATE_KEY',
        'BEARER',
    ];

    /**
     * Session and authentication identifier keys.
     *
     * @var list<non-empty-string>
     */
    public const array SESSION_KEYS = [
        'SESSION_ID',
        'SESSIONID',
        'PHPSESSID',
        'JSESSIONID',
        'SID',
        'ACCESS_TOKEN',
        'AUTH_TOKEN',
        'REFRESH_TOKEN',
        'ID_TOKEN',
        'CSRF_TOKEN',
        'XSRF_TOKEN',
        'JWT',
    ];

    /**
     * Financial and payment sensitive keys.
     *
     * @var list<non-empty-string>
     */
    public const array FINANCIAL_KEYS = [
        'CREDIT_CARD',
        'CARD_NUMBER',
        'CC_NUMBER',
        'CVV',
        'CVC',
        'CVV2',
        'CVC2',
        'CARD_CODE',
        'PAN',
        'IBAN',
        'ACCOUNT_NUMBER',
        'ROUTING_NUMBER',
        'PIN',
    ];

    /**
     * PII (Personally Identifiable Information) and identity keys.
     *
     * @var list<non-empty-string>
     */
    public const array IDENTITY_KEYS = [
        'SSN',
        'SOCIAL_SECURITY_NUMBER',
        'TAX_ID',
        'PASSPORT',
        'PASSPORT_NUMBER',
        'NATIONAL_ID',
        'DRIVER_LICENSE',
        'DRIVING_LICENCE',
    ];

    /**
     * One-time passwords and verification codes.
     *
     * @var list<non-empty-string>
     */
    public const array MFA_KEYS = [
        'OTP',
        'TOTP',
        'MFA_CODE',
        'VERIFICATION_CODE',
        'BACKUP_CODE',
    ];

    /**
     * Default list of sensitive field names and parameter tokens.
     *
     * @var list<non-empty-string>
     */
    public const array DEFAULT_SENSITIVE_KEYS = self::DEFAULT_CREDENTIAL_KEYS;

    /**
     * Complete list of all recognized sensitive keys across all categories.
     *
     * @var list<non-empty-string>
     */
    public const array ALL_SENSITIVE_KEYS = [
        ...self::DEFAULT_CREDENTIAL_KEYS,
        ...self::SESSION_KEYS,
        ...self::FINANCIAL_KEYS,
        ...self::IDENTITY_KEYS,
        ...self::MFA_KEYS,
    ];

    public const string DEFAULT_MASK = 'XXX';

    /**
     * @var list<string>
     */
    private array $patterns;

    /**
     * @var list<string>
     */
    private array $replacements;

    /**
     * @var array<string, true>
     */
    private array $sensitiveKeyMap;

    private ?string $sensitiveKeyRegex;

    /**
     * @param list<string> $sensitiveKeys
     */
    public function __construct(
        private array $sensitiveKeys = self::DEFAULT_SENSITIVE_KEYS,
        private string $mask = self::DEFAULT_MASK,
        private bool $maskAutonomousValues = false,
    ) {
        $map = [];
        $shortEscaped = [];
        $longEscaped = [];
        foreach ($this->sensitiveKeys as $key) {
            if ($key === '') {
                continue;
            }
            $upper = \strtoupper($key);
            $map[$upper] = true;
            $quoted = \preg_quote($key, '#');
            if (\strlen($key) <= 4) {
                $shortEscaped[] = $quoted;
            } else {
                $longEscaped[] = $quoted;
            }
        }

        $this->sensitiveKeyMap = $map;

        $patterns = [];
        $replacements = [];
        // Replacement strings interpret dollar signs and backslashes as backreferences.
        $literalMask = \str_replace(['\\', '$'], ['\\\\', '\\$'], $this->mask);

        $keyAlternatives = [];
        // Short prefixes like PASS/AUTH/PIN/PAN require a separator, digit, or camelCase transition to avoid masking ordinary words (e.g. author, passed, ping).
        $shortSuffix = '(?-i:(?:(?:_|-|[0-9]|(?<=[a-z])[A-Z]|(?<=[A-Z])[A-Z][a-z])[A-Za-z0-9_-]*)?)';
        if ($shortEscaped !== []) {
            $keyAlternatives[] = '(?:' . \implode('|', $shortEscaped) . ')' . $shortSuffix;
        }
        if ($longEscaped !== []) {
            $keyAlternatives[] = '(?:' . \implode('|', $longEscaped) . ')[A-Za-z0-9_-]*';
        }

        if ($keyAlternatives !== []) {
            $keyPattern = '(?:' . \implode('|', $keyAlternatives) . ')';
            $this->sensitiveKeyRegex = '#^' . $keyPattern . '$#i';

            $patterns = [
                // replace credentials in XML tags, handling both well-formed and malformed tags
                '#<(?<start_tag>(?<inner_tag>' . $keyPattern . ')(?:\s[^>]{0,256})?)>([^<]{1,8192})(</(?<end_tag>\2>)?)?#uis',
                // replace credentials in URL parameters
                '#(?<url_param>[&?]' . $keyPattern . ')=[^&\\n<>]*#uis',
                // replace credentials in `print_r` calls (bounded to avoid catastrophic backtracking)
                '#(?<start_php_array>\[[^\]\r\n]{0,128}?(?<![A-Za-z])' . $keyPattern . '(?![A-Za-z])[^\]\r\n]{0,128}?\]\s*+=>\s*+)(.+?)(?<end_php_array>\r?\n|\[|\))#uis',
                // replace credentials in JSON-like strings (strings, numbers, booleans, null; possessive to avoid PCRE2 JIT stack overflow)
                '#(?<json_key>"' . $keyPattern . '"\s*+:\s*+)(?:"[^"\\\\]*+(?:\\\\.[^"\\\\]*+)*+"|(?:-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null)(?![A-Za-z0-9_]))#uis',
                // replace credentials in command-line or configuration strings (allows --flag="secret" and DB_PASSWORD="secret")
                '#(?<cli_param>(?<![A-Za-z0-9])' . $keyPattern . ')="[^"\\\\]*+(?:\\\\.[^"\\\\]*+)*+"#uis',
            ];

            $replacements = [
                '<$1>' . $literalMask . '$4', // XML tag masking
                '$1=' . $literalMask, // URL parameter masking
                '$1' . $literalMask . '$3', // print_r output masking
                '$1"' . $literalMask . '"', // JSON-like string masking
                '$1="' . $literalMask . '"', // CLI or config parameter masking
            ];
        } else {
            $this->sensitiveKeyRegex = null;
        }

        if ($this->maskAutonomousValues) {
            // Autonomous private keys (bounded body)
            $patterns[] = '#(-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----)[\s\S]{1,16384}?(-----END (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----)#';
            $replacements[] = '$1 ' . $literalMask . ' $2';

            // Autonomous Authorization header
            $patterns[] = '#\b(Authorization:\s*(?:Bearer|Basic)\s+)[^\r\n]+#i';
            $replacements[] = '$1' . $literalMask;

            // Autonomous JWT tokens (ey...)
            $patterns[] = '#\bey[A-Za-z0-9_-]{10,}\.ey[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}#';
            $replacements[] = $literalMask;
        }

        $this->patterns = $patterns;
        $this->replacements = $replacements;
    }

    /**
     * Static helper for single-call masking.
     *
     * @param list<string> $sensitiveKeys
     */
    public static function maskData(
        mixed $data,
        array $sensitiveKeys = self::DEFAULT_SENSITIVE_KEYS,
        string $mask = self::DEFAULT_MASK,
        bool $maskAutonomousValues = false,
    ): mixed {
        return (new self($sensitiveKeys, $mask, $maskAutonomousValues))->mask($data);
    }

    /**
     * Factory configured with all sensitive keys (credentials, session, financial, identity, MFA).
     */
    public static function createStrict(
        string $mask = self::DEFAULT_MASK,
        bool $maskAutonomousValues = true,
    ): self {
        return new self(self::ALL_SENSITIVE_KEYS, $mask, $maskAutonomousValues);
    }

    /**
     * Recursively masks sensitive data in arrays, strings, or scalar values.
     */
    public function mask(mixed $data, int $depth = 0): mixed
    {
        if ($depth >= 64) {
            return $this->mask;
        }

        if ($data === '' || $data === null || $data === false || $data === [] || $data === 0) {
            return $data;
        }

        if (\is_array($data)) {
            $masked = [];
            foreach ($data as $key => $value) {
                if ($this->isSensitiveKey((string) $key)) {
                    $masked[$key] = $this->mask;
                } else {
                    $masked[$key] = $this->mask($value, $depth + 1);
                }
            }

            return $masked;
        }

        if (!\is_string($data) || $this->patterns === []) {
            return $data;
        }

        $result = @\preg_replace($this->patterns, $this->replacements, $data);

        return $result ?? $this->mask;
    }

    private function isSensitiveKey(string $key): bool
    {
        if ($this->sensitiveKeyRegex === null) {
            return false;
        }

        $upper = \strtoupper($key);
        if (isset($this->sensitiveKeyMap[$upper])) {
            return true;
        }

        return \preg_match($this->sensitiveKeyRegex, $key) === 1;
    }
}
