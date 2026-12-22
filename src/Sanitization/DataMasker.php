<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Sanitization;

/**
 * Masks sensitive information (passwords, tokens, secrets, API keys, credentials, financial details)
 * across strings, structured arrays, XML, JSON, URL query strings, HTTP headers, and print_r dumps.
 *
 * Arrays, stdClass and JsonSerializable objects are walked; other objects are returned unchanged.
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
        'AUTHORIZATION',
        'COOKIE',
        'CREDENTIAL',
        'APP_KEY',
        'ENCRYPTION_KEY',
        'SUBSCRIPTION_KEY',
        'CODE_VERIFIER',
        'PASSWORT',
        'PW',
        'ACCOUNT_KEY',
        'SHARED_ACCESS_KEY',
        'SIGNATURE',
        'SIG',
        'SALT',
        'NONCE_KEY',
        'LOGGED_IN_KEY',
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
        'SESSION',
        'REMEMBER_TOKEN',
        'REMEMBER_WEB',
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
     * The same patterns without the u modifier, used when the input is not valid UTF-8.
     *
     * @var list<string>
     */
    private array $bytePatterns;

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
        $plainKeys = true;
        foreach ($this->sensitiveKeys as $key) {
            if ($key === '') {
                continue;
            }
            $plainKeys = $plainKeys && \preg_match('/^[A-Za-z0-9_-]+$/D', $key) === 1;
            $map[self::normalizeKey($key)] = true;
            // Treat "_" and "-" as equivalent and optional separators (API_KEY matches api-key, x-api-key, apikey).
            $quoted = \str_replace('_', '[_-]?', \preg_quote($key, '#'));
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
        // Sensitive words may appear after a prefix (new_password, client_secret, x-api-key, userPassword).
        $longPrefix = '(?:[A-Za-z0-9_.-]{0,64}?)';
        // Short words must start at a separator, digit, or camelCase boundary (user_pin, newPin) but not inside words (compass, bypass).
        $shortPrefix = '(?:[A-Za-z0-9_.-]{0,64}?(?:[_.-]|[0-9]|(?-i:(?<=[a-z])(?=[A-Z]))))?';
        // Short prefixes like PASS/AUTH/PIN/PAN require a separator, digit, or camelCase transition to avoid masking ordinary words (e.g. author, passed, ping).
        $shortSuffix = '(?-i:(?:(?:_|-|[0-9]|(?<=[a-z])[A-Z]|(?<=[A-Z])[A-Z][a-z])[A-Za-z0-9_-]*+)?)';
        if ($shortEscaped !== []) {
            $keyAlternatives[] = $shortPrefix . '(?:' . \implode('|', $shortEscaped) . ')' . $shortSuffix;
        }
        if ($longEscaped !== []) {
            $keyAlternatives[] = $longPrefix . '(?:' . \implode('|', $longEscaped) . ')[A-Za-z0-9_-]*+';
        }

        // Optional authorization scheme kept visible in header masks ("Authorization: Bearer XXX").
        $scheme = '(?:(?:Bearer|Basic|Digest|Negotiate|Token)[ \t]++)?';

        if ($keyAlternatives !== []) {
            $keyPattern = '(?:' . \implode('|', $keyAlternatives) . ')';
            // Array keys: the word can be anywhere in the key (user[password], x[api][key][0]), after a prefix of any length.
            $keyWords = [];
            if ($longEscaped !== []) {
                $keyWords[] = \implode('|', $longEscaped);
            }
            if ($shortEscaped !== []) {
                $keyWords[] = '(?:(?<![A-Za-z\x80-\xff])|(?-i:(?<=[a-z])(?=[A-Z])))(?:' . \implode('|', $shortEscaped)
                    . ')(?:(?![A-Za-z\x80-\xff])|(?-i:(?<=[a-z])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])))';
            }
            // The separator is an optional group, because the JIT of PCRE 10.45 and 10.46 misses matches with "{0,8}".
            $this->sensitiveKeyRegex = '#' . \str_replace('[_-]?', '(?:[^A-Za-z0-9]{1,8})?', \implode('|', $keyWords)) . '#i';

            $value = '(?:-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null)(?![A-Za-z0-9_])';
            $sq = '\'(?:[^\'\\\\]++|\\\\[\s\S])*+\'';
            $dq = '"(?:[^"\\\\]++|\\\\[\s\S])*+"';
            // A string inside JSON that is itself escaped inside a JSON string: \"...\" (with \\\" for inner quotes).
            $escapedString = '\\\\"(?:[^\\\\]++|\\\\[^\\\\"]|\\\\\\\\(?:\\\\[\s\S]|[^\\\\]))*+\\\\"';
            // A value that an earlier pattern already masked (keeps "Password=XXX;Database=d" intact).
            $maskedValue = \preg_quote($this->mask, '#') . '(?![^;&\s"<>\#\\\\])';
            // Shell-style single-quoted value, incl. the '\'' idiom and PHP-style \' escapes.
            $shellSq = '\'(?:[^\'\\\\]++|\\\\[\s\S])*+\'(?:\\\\\'\'(?:[^\'\\\\]++|\\\\[\s\S])*+\')*+';
            // A key without "=" skips its whole word: a later key in it would search the same text again.
            // (not with own keys such as "a.b" or "a[b]", they can end behind this word)
            $skip = $plainKeys ? '(*SKIP)(*FAIL)' : '(*FAIL)';
            $assign = '(?:[ \t]*+=[ \t]*+|(?![A-Za-z0-9_-])' . $skip . ')';
            // Start of a line, also inside JSON strings where newlines are escaped as \n / \r.
            $lineStart = '(?:^|(?<=\\\\[nr]))';
            // var_dump nested blocks: array(2) {...}, object(Foo)#1 (2) {...}, class Foo#1 (2) {...}
            // (like every nested block below: without its end, e.g. in a truncated dump, it is masked to the end of
            // the input, otherwise every sensitive key in it would search the rest of the input again)
            $varDumpBlock = '\s*+(?:array\(\d++\)|object\([^)\r\n]*+\)\#\d++[ \t]*+\(\d++\)|class[ \t]++[^\r\n{]{1,256}?)\s*+(?:(?<%1$s>\{(?:[^{}"]++|"(?:[^"\r\n]++|"(?![ \t]*+(?:\r?\n|$)))*+"(?=[ \t]*+(?:\r?\n|$))|"|(?&%1$s))*+\})|\{[\s\S]*+)';
            $patterns = [
                // XML tags (optionally namespaced, e.g. wsse:Password) incl. CDATA, well-formed or malformed; self-closing tags are skipped
                // (a CDATA section without end is masked to the end of the input, so that it is only searched once)
                '#<(?<start_tag>(?<inner_tag>(?:[A-Za-z0-9_.-]++:)?' . $keyPattern . ')(?:\s[^>]{0,256})?)(?<!/)>((?:[^<]++|<!\[CDATA\[(?:[\s\S]*?\]\]>|[\s\S]*+))++)(</(?<end_tag>\2>)?)?#uis',
                // print_r/var_dump dumps: nested Array/Object blocks; in indented (real) dumps the value plus continuation lines up to the next key or closing ) / },
                // otherwise (flattened or ad-hoc text) the value up to the next "[key] =>", " )" or end of line
                // (a next key of at most 512 bytes, so that not every " [" searches the rest of the line for its "]";
                // only the key of an indented line may contain "[", so that not every "[" of a line searches the key)
                '#(?<start_php_array>(?:(?<pr_indent>^[ \t]++)\[[^\]\r\n]{0,128}?|\[[^\[\]\r\n]{0,128}?)(?<![A-Za-z])' . $keyPattern . '(?![A-Za-z])[^\]\r\n]{0,128}?\][ \t]*+=>[ \t]*+)'
                    . '(?:' . \sprintf($varDumpBlock, 'vd_nested') . '|(?:Array|[^\r\n()]{1,128}? Object)\s*+(?:(?<php_nested>\((?:[^()]++|(?&php_nested))*+\))|\([\s\S]*+)'
                    . '|(?(pr_indent)[^\r\n]*+(?:\r?\n(?![ \t]*+(?:\[[^\]\r\n]*+\][ \t]*+=>|[)}]))[^\r\n]*+)*+'
                    . '|[^\r\n]*?(?=[ \t]++\[[^\]\r\n]{0,512}+\][ \t]*+=>|[ \t]++\)|[\r\n]|$)))#uism',
                // var_export output, PHP array source and Xdebug var_dump ('password' => 'secret', "token" => array (...))
                '#(?<php_export_key>(?:\'' . $keyPattern . '\'|"' . $keyPattern . '"|(?:public|protected|private)[ \t]++(?:readonly[ \t]++)?\$' . $keyPattern . ')\s*+=>\s*+)(?:'
                    . \sprintf($varDumpBlock, 'xd_nested') . '|' . $sq . '|' . $dq
                    . '|(?:array\s*+|\\\\?[A-Za-z_\\\\][A-Za-z0-9_\\\\]*+::__set_state\s*+\(\s*+(?:array\s*+)?)?'
                    . '(?:(?<php_export_nested>[(\[](?:[^()\[\]\'"]++|' . $sq . '|' . $dq . '|(?&php_export_nested))*+[)\]])\)?|[(\[][\s\S]*+)'
                    // Xdebug-style var_dump values: string(6) "secret" (unescaped, may span lines), int(1), bool(true)
                    . '|string\(\d++\)\s*+"(?:(?:[^"]++|"(?![ \t]*+(?:\r?\n|$)))*+"|[\s\S]*+)|(?:int|float|bool)\([^)\r\n]*+\)|' . $value . ')#uis',
                // serialize() output (s:8:"password";s:6:"secret";), including protected/private property names
                '#(?<serialized_key>s:\d++:"(?:\x00[^\x00"]*+\x00)?' . $keyPattern . '";)(?:s:\d++:"[\s\S]*?";(?=[a-zA-Z]:|N;|\}|$)|i:-?\d++;|d:[^;"]++;|b:[01];|N;)#uis',
                // ... and serialize() output embedded in a JSON string (s:8:\"password\";s:6:\"secret\";)
                '#(?<serialized_key_escaped>s:\d++:\\\\"' . $keyPattern . '\\\\";)(?:s:\d++:\\\\"[\s\S]*?\\\\";(?=[a-zA-Z]:|N;|\}|"|$)|i:-?\d++;|d:[^;"]++;|b:[01];|N;)#uis',
                // JSON: strings, numbers, booleans, null, and arrays/objects (possessive to avoid PCRE2 JIT stack overflow);
                // an array/object without end (e.g. a truncated log line) is masked to the end of the input
                '#(?<json_key>"' . $keyPattern . '"\s*+:\s*+)(?:"[^"\\\\]*+(?:\\\\.[^"\\\\]*+)*+"'
                    . '|(?<json_composite>[\[{](?:[^\[\]{}"]++|"[^"\\\\]*+(?:\\\\.[^"\\\\]*+)*+"|(?&json_composite))*+[\]}])|[\[{][\s\S]*+|' . $value . ')#uis',
                // JSON embedded as an escaped string inside JSON ({"body":"{\"password\":\"secret\"}"}), incl. arrays/objects
                '#(?<escaped_json_key>\\\\"' . $keyPattern . '\\\\"\s*+:\s*+)(?:' . $escapedString
                    . '|(?<escaped_json_composite>[\[{](?:[^\[\]{}\\\\]++|' . $escapedString . '|\\\\[^"]|(?&escaped_json_composite))*+[\]}])|[\[{][\s\S]*+|' . $value . ')#uis',
                // WordPress-style define('DB_PASSWORD', 'secret')
                '#(?<php_define>define\s*+\(\s*+(?:\'' . $keyPattern . '\'|"' . $keyPattern . '")\s*+,\s*+)(?:' . $sq . '|' . $dq . ')#uis',
                // INI/properties lines with spaces around "=" (password = correct horse): the value runs to the end of the line or the next &
                '#^(?<ini_line>[ \t]*+' . $keyPattern . '(?:[ \t]++=(?![=>~])[ \t]*+|=[ \t]++)' . $scheme . ')(?!["\'])[^\r\n&]++#uism',
                // ... the same inside JSON strings (after an escaped \n), stopping at the end of the JSON string
                '#(?<=\\\\[nr])(?<ini_line_escaped>[ \t]*+' . $keyPattern . '(?:[ \t]++=(?![=>~])[ \t]*+|=[ \t]++)' . $scheme . ')(?!\\\\?["\'])(?:[^\r\n&\\\\"]++|\\\\[^nr])++#uis',
                // ;-separated connection strings (Server=x;Password=S3 cret;): the value runs to the next ;
                '#(?<=;)(?<conn_param>[ \t]*+' . $keyPattern . '[ \t]*+=[ \t]*+)(?!\\\\?["\'])(?:[^;\r\n"\\\\]++|\\\\(?![nr;])[\s\S]|"(?![ \t]*+(?:[,}\]:]|$)))++#uis',
                // URL/form parameters, fragments and unquoted KEY=value, including nested keys (user[password]=, user%5Bpassword%5D=)
                // (the outer keys are walked once and without backtracking; without a sensitive key behind them, they are skipped)
                '#(?<url_param>(?:(?<![^\s&?\#;,|:(\[{"\'])|(?<=\\\\[nrt]))(?:[A-Za-z0-9_.-]*+(?:\]|%5D)?(?:\[|%5B))*' . ($plainKeys ? '+' : '') . '(?:' . $keyPattern . '(?:\]|%5D)*+[ \t]*+=(?![=>~])[ \t]*+(?!' . $scheme . $maskedValue . ')' . $scheme . '|' . $skip . '))(?!\\\\?["\'])[^&\s"<>\#\\\\]*+#uis',
                // command-line or configuration strings with double quotes (--password="secret", DB_PASSWORD = "secret")
                '#(?<cli_param>(?<![A-Za-z0-9])' . $keyPattern . $assign . ')"[^"\\\\]*+(?:\\\\.[^"\\\\]*+)*+"#uis',
                // ... JSON-escaped inside a JSON string ({"cmd":"export DB_PASSWORD=\"secret\""})
                '#(?<cli_param_escaped>(?<![A-Za-z0-9])' . $keyPattern . $assign . ')' . $escapedString . '#uis',
                // ... and with single quotes (DB_PASSWORD='secret', WHERE password = 'secret', shell '\'' idiom)
                '#(?<cli_param_single>(?<![A-Za-z0-9])' . $keyPattern . $assign . ')' . $shellSq . '#uis',
                // space-separated CLI flags (--password secret, --client-secret "secret")
                '#(?<cli_flag>(?<![A-Za-z0-9_-])--?' . $keyPattern . '[ \t]++)(?!-)(?:' . $dq . '|' . $shellSq . '|[^\s"\'\\\\]++)#uis',
                // curl -H 'X-Api-Key: secret' / --header "Authorization: Bearer secret"
                '#(?<![A-Za-z0-9-])(?<cli_header>(?:-H|--header)(?:\s++|=)(?<hdq>["\'])?' . $keyPattern . '[ \t]*+:[ \t]*+' . $scheme . ')(?(hdq)(?:\k<hdq>\\\\\k<hdq>\k<hdq>|(?!\k<hdq>)[\s\S])*+|\S*+)#uis',
                // header and YAML-style lines (X-Api-Key: secret, "> Authorization: Bearer secret" from curl -v, "- password: secret")
                // (YAML block scalars "password: |" also mask the following more-indented lines)
                '#^(?<header_line>(?<hind>[ \t]*+)(?:[-<>*][ \t]++)?(?:(?<hq>")|\'?)' . $keyPattern . '(?(hq)"|\'?)[ \t]*+:[ \t]*+(?(hq)(?!["{\[]))' . $scheme . ')'
                    . '(?:[|>][+-]?[0-9]?[ \t]*+(?:\r?\n(?:[ \t]*+\r?\n)*+\k<hind>[ \t]++[^\r\n]*+)++|[^\r\n]++)#uism',
                // ... the same inside JSON strings, where lines are separated by escaped \n / \r\n
                '#(?<=\\\\[nr])(?<header_line_escaped>[ \t]*+(?:[-<>*][ \t]++)?' . $keyPattern . '[ \t]*+:[ \t]*+' . $scheme . ')(?:[^\\\\"\r\n]++|\\\\[^nr])++#uis',
            ];

            $replacements = [
                '<${1}>' . $literalMask . '${4}', // XML tag masking
                '${1}' . $literalMask, // print_r output masking
                '${1}\'' . $literalMask . '\'', // var_export masking
                '${1}s:' . \strlen($this->mask) . ':"' . $literalMask . '";', // serialize() masking
                '${1}s:' . \strlen($this->mask) . ':\\\\"' . $literalMask . '\\\\";', // escaped serialize() masking
                '${1}"' . $literalMask . '"', // JSON masking
                '${1}\\\\"' . $literalMask . '\\\\"', // escaped JSON masking
                '${1}\'' . $literalMask . '\'', // define() masking
                '${1}' . $literalMask, // INI line masking
                '${1}' . $literalMask, // escaped INI line masking
                '${1}' . $literalMask, // connection string masking
                '${1}' . $literalMask, // URL parameter masking
                '${1}"' . $literalMask . '"', // CLI or config parameter masking
                '${1}\\\\"' . $literalMask . '\\\\"', // escaped CLI or config parameter masking
                '${1}\'' . $literalMask . '\'', // single-quoted CLI or config parameter masking
                '${1}' . $literalMask, // CLI flag masking
                '${1}' . $literalMask, // curl header masking
                '${1}' . $literalMask, // header line masking
                '${1}' . $literalMask, // escaped header line masking
            ];
        } else {
            $this->sensitiveKeyRegex = null;
        }

        // Credentials embedded in URLs (mysql://user:secret@host, redis://:secret@host; the last "@" before the host wins)
        $patterns[] = '#(?:(?<=://)|(?<=:\\\\/\\\\/))(?<url_userinfo>[^/\s:@\\\\]*+:)[^\s/]+(?=@[^\s@/"\'\\\\]*+(?:[/?\#\s"\'),\\\\]|$))#u';
        $replacements[] = '${1}' . $literalMask;
        // curl-style -u secret: (API key as user name, e.g. Stripe) / -u user:secret / --user='user:secret'
        // (a "curl" without a match skips its whole command: a later "curl" in it would search the same text again)
        $patterns[] = '#(?<cli_user_only>(?:\bcurl\b|\G(?!^))[^\r\n|;&]*?[ \t](?:-u|--user)(?:\s++|=)["\']?)[^\s:"\']++(?=:(?:["\'\s]|$))|\bcurl\b[^\r\n|;&]*+(*SKIP)(*FAIL)#u';
        $replacements[] = '${1}' . $literalMask;
        $patterns[] = '#(?<cli_user>(?:\bcurl\b|\G(?!^))[^\r\n|;&]*?[ \t](?:-u|--user)(?:\s++|=)(?<uq>["\'])?[^\s:"\']*+:)(?(uq)(?:\k<uq>\\\\\k<uq>\k<uq>|(?!\k<uq>)[\s\S])*+|\S++)|\bcurl\b[^\r\n|;&]*+(*SKIP)(*FAIL)#u';
        $replacements[] = '${1}' . $literalMask;

        // MySQL client password glued to -p (mysql -uroot -pS3cret), behind other options
        // (the options are walked once and without backtracking; a client without such a "-p" skips its options,
        // a later client name in them would walk the same options again)
        $patterns[] = '#(?<mysql_p>(?<![A-Za-z0-9_-])(?:mysql|mysqldump|mysqladmin|mysqlimport|mysqlcheck)(?=[ \t])(?:(?![ \t]++-p[^\s-])[ \t]++-[^\s]*+(?:[ \t]++[^\s-][^\s]*+)?)*+(?:[ \t]++-p(?=[^\s-])|(*SKIP)(*FAIL)))\S++#u';
        $replacements[] = '${1}' . $literalMask;

        if ($this->maskAutonomousValues) {
            // Autonomous private keys (PEM and PGP armor); a key without END line is masked to the end of the input
            $patterns[] = '#(-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----)(?:[\s\S]*?(-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----)|[\s\S]*+)#';
            $replacements[] = '${1} ' . $literalMask . ' ${2}';

            // Autonomous Authorization header anywhere in text, any scheme; stops at quotes so surrounding JSON/CLI stays intact
            $patterns[] = '#(?:(?<![A-Za-z0-9_])|(?<=\\\\[nrt]))((?:Proxy-)?Authorization:[ \t]*+' . $scheme . ')[^\r\n"\'\\\\]+#i';
            $replacements[] = '${1}' . $literalMask;

            // Autonomous JWT tokens (ey...)
            $patterns[] = '#\bey[A-Za-z0-9_-]{10,}\.ey[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}#';
            $replacements[] = $literalMask;
        }

        $this->patterns = $patterns;
        $this->bytePatterns = \array_map(
            static fn (string $pattern): string => (string) \preg_replace('/u([a-z]*)$/', '$1', $pattern),
            $patterns,
        );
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
        /** @var \SplObjectStorage<\JsonSerializable|\stdClass, array{int, mixed}> $copies */
        $copies = new \SplObjectStorage();

        return $this->maskValue($data, $depth, $copies);
    }

    /**
     * @param \SplObjectStorage<\JsonSerializable|\stdClass, array{int, mixed}> $copies the depth and the masked copy of each
     *        object, so that shared and cyclic objects are not walked again, unless a smaller depth cuts off less
     */
    private function maskValue(mixed $data, int $depth, \SplObjectStorage $copies): mixed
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
                    $masked[$key] = $this->maskValue($value, $depth + 1, $copies);
                }
            }

            return $masked;
        }

        if (($data instanceof \JsonSerializable || $data instanceof \stdClass) && $copies->offsetExists($data)) {
            [$copyDepth, $copy] = $copies->offsetGet($data);
            if ($copyDepth <= $depth) {
                return $copy;
            }
        }

        if ($data instanceof \JsonSerializable) {
            // The mask is used if the object contains itself.
            $copies->offsetSet($data, [$depth, $this->mask]);
            $copy = $this->maskValue($data->jsonSerialize(), $depth + 1, $copies);
            $copies->offsetSet($data, [$depth, $copy]);

            return $copy;
        }

        if ($data instanceof \stdClass) {
            $copy = new \stdClass();
            $copies->offsetSet($data, [$depth, $copy]);
            foreach (\get_object_vars($data) as $key => $value) {
                $copy->{$key} = $this->isSensitiveKey((string) $key) ? $this->mask : $this->maskValue($value, $depth + 1, $copies);
            }

            return $copy;
        }

        if (!\is_string($data)) {
            return $data;
        }

        if (\preg_match('/^[aO]:\d++:/', $data) === 1) {
            $offset = 0;
            $serialized = $this->maskSerialized($data, $offset, 0);
            if ($serialized !== null && $offset === \strlen($data)) {
                return $serialized[0];
            }
        }

        $result = @\preg_replace($this->patterns, $this->replacements, $data);
        if ($result === null && \preg_last_error() === \PREG_BAD_UTF8_ERROR) {
            // Not valid UTF-8 (Latin-1 input, truncated multibyte text): mask byte-wise instead of dropping the message.
            $result = @\preg_replace($this->bytePatterns, $this->replacements, $data);
        }

        // Fail closed: on a PCRE error the whole value is masked.
        return $result ?? $this->mask;
    }

    /**
     * Walks serialize() output using its length prefixes, masks values of sensitive keys and string values,
     * and re-serializes. Returns [serialized text, scalar value] or null when the input is not parseable.
     *
     * @return array{0: string, 1: ?string}|null
     */
    private function maskSerialized(string $data, int &$offset, int $depth): ?array
    {
        if ($depth > 64) {
            return null;
        }

        $type = $data[$offset] ?? '';
        if ($type === 'N') {
            if (\substr($data, $offset, 2) !== 'N;') {
                return null;
            }
            $offset += 2;

            return ['N;', null];
        }

        if ($type === 'b' || $type === 'i' || $type === 'd') {
            if (\preg_match('/\G[bid]:([^;:"{}]*+);/', $data, $match, 0, $offset) !== 1) {
                return null;
            }
            $offset += \strlen($match[0]);

            return [$match[0], $match[1]];
        }

        if ($type === 's') {
            if (\preg_match('/\Gs:(\d{1,10}):"/', $data, $match, 0, $offset) !== 1) {
                return null;
            }
            $length = (int) $match[1];
            $start = $offset + \strlen($match[0]);
            if ($length > \strlen($data) - $start || \substr($data, $start + $length, 2) !== '";') {
                return null;
            }
            $offset = $start + $length + 2;
            $string = \substr($data, $start, $length);

            return [$match[0] . $string . '";', $string];
        }

        if ($type === 'a' || $type === 'O') {
            $header = $type === 'a' ? '/\Ga:(\d++):\{/' : '/\GO:\d++:"[^"]*+":(\d++):\{/';
            if (\preg_match($header, $data, $match, 0, $offset) !== 1) {
                return null;
            }
            $offset += \strlen($match[0]);
            $body = '';
            for ($i = (int) $match[1]; $i > 0; --$i) {
                $key = $this->maskSerialized($data, $offset, $depth + 1);
                $value = $this->maskSerialized($data, $offset, $depth + 1);
                if ($key === null || $value === null) {
                    return null;
                }

                // Property names of protected/private members look like "\0*\0password" or "\0Class\0password".
                $name = $key[1];
                if ($name !== null && \str_contains($name, "\0")) {
                    $name = \substr($name, (int) \strrpos($name, "\0") + 1);
                }

                if ($name !== null && $this->isSensitiveKey($name)) {
                    $body .= $key[0] . 's:' . \strlen($this->mask) . ':"' . $this->mask . '";';
                } elseif ($value[0][0] === 's' && $value[1] !== null) {
                    $masked = $this->mask($value[1], $depth + 1);
                    $masked = \is_string($masked) ? $masked : $this->mask;
                    $body .= $key[0] . 's:' . \strlen($masked) . ':"' . $masked . '";';
                } else {
                    $body .= $key[0] . $value[0];
                }
            }
            if (($data[$offset] ?? '') !== '}') {
                return null;
            }
            ++$offset;

            return [$match[0] . $body . '}', null];
        }

        return null;
    }

    private function isSensitiveKey(string $key): bool
    {
        if ($this->sensitiveKeyRegex === null) {
            return false;
        }

        if (isset($this->sensitiveKeyMap[self::normalizeKey($key)])) {
            return true;
        }

        // Fail closed: on a PCRE error the key is sensitive.
        return \preg_match($this->sensitiveKeyRegex, $key) !== 0;
    }

    private static function normalizeKey(string $key): string
    {
        return \str_replace('-', '_', \strtoupper($key));
    }
}
