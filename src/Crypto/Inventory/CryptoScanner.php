<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Crypto\Inventory;

/**
 * Lists places in a PHP project that mention public-key cryptography, so a person or an agent knows where to read.
 * It never decides what a use is.
 *
 * It does not open files whose names usually mean secrets (.env, auth.json, credentials.ini, private key files,
 * keystores): they are reported by name. Secrets in files with other names are read, but a candidate holds only the
 * matched term, never the rest of the line. A private key block inside a scanned file is reported by location only.
 *
 * Content of a supported file type that was skipped is reported as `not-examined`, so a gap is never silent. Symlinks,
 * other file types and ignored directories are not followed or listed. A file without an extension is read if it starts
 * like a PHP file, e.g. `bin/console`.
 */
final readonly class CryptoScanner
{
    private const string KEY_FILE = '/(?:\.(?:pem|key|crt|cer|der|p8|p12|pfx|jks|keystore|pub|asc|gpg)|(?:^|\/)id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?)$/i';

    private const string SECRET_FILE = '/(?:^|\/)(?:\.env(?:\.[^\/]*)?|auth\.json|\.npmrc|\.netrc|[^\/]*\.tfvars(?:\.json)?|[^\/]*\.tfstate(?:\.backup)?|\.my\.cnf|service-account[^\/]*\.json|credentials|secrets?\.(?:env|php[3-8]?)|secrets?|passwords?|credential|(?:[^\/]*[._-])?(?:credentials?|secrets?|passwords?)(?:[._-][^\/]*)?\.(?:ya?ml|json|ini|conf|cnf|xml|toml|neon)(?:\.dist)?)$/i';

    private const string TEXT_FILE = '/\.(?:php[3-8]?|phtml|inc|module|install|theme|twig|ya?ml|neon|xml|ini|conf|cnf|json|toml|sh)(?:\.dist)?$|(?:^|\/)(?:Dockerfile[^\/]*|\.htaccess)$/i';

    private const string TEST_PATH = '/(?:^|\/)(?:tests?|Tests?|spec|fixtures?|Fixtures?|examples?|docs?)\//';

    private const string PRIVATE_KEY_BEGIN = '/-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----/';

    private const string PRIVATE_KEY_END = '/-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----/';

    /** Base64 or an encryption header, optionally quoted, commented or concatenated; also matches empty lines. */
    private const string PRIVATE_KEY_BODY = '/^[\s\'".*#\/]*+(?:(?:Proc-Type|DEK-Info|Version|Comment):.*|[A-Za-z0-9+\/=]*+(?:\\\\[rn])*+[\s\'".,;\\\\]*+)$/';

    /** An algorithm name alone on a line also looks like Base64. */
    private const string ALGORITHM_ONLY = '/^[\s\'",;]*+(?:[RPE]S[0-9]{3}K?|EdDSA|Ed25519|X25519|RSA|DSA|ECDSA|ECDHE?|OAEP)[\s\'",;]*+$/';

    private const string PHP_START = '/^(?:\xEF\xBB\xBF)?(?:#![^\n]*php|\s*<\?(?:php|=))/i';

    private const int MAX_LINE_BYTES = 4000;

    private const string NOT_EXAMINED = 'not-examined';

    private const array IGNORED_DIRECTORIES = ['.git', '.hg', '.svn', 'node_modules', '.idea', '.phpunit.cache', '.phpstan.cache'];

    /**
     * @param int $maxPerPattern candidates per pattern and file; one helper used everywhere is one place to read
     */
    public function __construct(
        private bool $includeVendor = false,
        private int $maxFileBytes = 1_048_576,
        private int $maxPerPattern = 20,
    ) {
        if ($maxFileBytes < 1 || $maxPerPattern < 1) {
            throw new \InvalidArgumentException('Limits must be positive.');
        }
    }

    public function scan(string $directory): CryptoScanResult
    {
        $root = \realpath($directory);
        if ($root === false || !\is_dir($root)) {
            throw new \InvalidArgumentException('The directory does not exist.');
        }

        $candidates = [];
        $filesScanned = 0;
        foreach ($this->files($root) as [$relative, $absolute]) {
            $testOrExample = \preg_match(self::TEST_PATH, $relative) === 1;
            $name = \basename($relative);

            if ($absolute === null) {
                $candidates[] = self::notExamined($relative, null, $name, 'Not examined: the file or directory is not accessible. Check its permissions', $testOrExample);
                continue;
            }
            if (\preg_match(self::SECRET_FILE, $relative) === 1) {
                $candidates[] = new CryptoCandidate($relative, null, 'secret-file', 'unknown', $name, 'Not opened: usually holds secrets. Check by hand whether it holds keys or algorithm settings', $testOrExample);
                continue;
            }
            if (\preg_match(self::KEY_FILE, $relative) === 1) {
                $candidates[] = new CryptoCandidate($relative, null, 'key-file', 'unknown', $name, 'Not opened: key or certificate file. Find its algorithm and size without printing private material', $testOrExample);
                continue;
            }
            $isComposer = $name === 'composer.json' || $name === 'composer.lock';
            if (!$isComposer && \preg_match(self::TEXT_FILE, $relative) !== 1 && !self::isPhpWithoutExtension($name, $absolute)) {
                continue;
            }

            $size = \filesize($absolute);
            if ($size === false || $size > $this->maxFileBytes) {
                $candidates[] = self::notExamined($relative, null, $name, 'Not examined: the file is larger than the limit or its size is unknown. Search it by hand or raise maxFileBytes', $testOrExample);
                continue;
            }
            $content = \is_readable($absolute) ? \file_get_contents($absolute) : false;
            if ($content === false || \str_contains(\substr($content, 0, 8192), "\0")) {
                $candidates[] = self::notExamined($relative, null, $name, 'Not examined: the file cannot be read or holds binary content', $testOrExample);
                continue;
            }
            ++$filesScanned;

            if ($isComposer) {
                \array_push($candidates, ...self::composerCandidates($relative, $content, $testOrExample));
                if ($name === 'composer.lock') {
                    continue;
                }
            }

            \array_push($candidates, ...$this->lineCandidates($relative, $content, $testOrExample));
        }

        return new CryptoScanResult($candidates, $filesScanned);
    }

    /**
     * @return list<array{string, string|null}> relative path and absolute path, or null if the entry is not accessible;
     *                                          sorted for stable output
     */
    private function files(string $root): array
    {
        $files = [];
        $pending = [''];
        while ($pending !== []) {
            $directory = \array_pop($pending);
            $entries = @\scandir($root . '/' . $directory);
            if ($entries === false) {
                if ($directory === '') {
                    throw new \InvalidArgumentException('The directory cannot be read.');
                }
                $files[] = [\rtrim($directory, '/'), null];
                continue;
            }

            foreach ($entries as $name) {
                if ($name === '.' || $name === '..') {
                    continue;
                }
                $relative = $directory . $name;
                $absolute = $root . '/' . $relative;
                if (@\lstat($absolute) === false) {
                    // the directory can be listed but not entered
                    $files[] = [$relative, null];
                } elseif (\is_link($absolute)) {
                    continue;
                } elseif (\is_dir($absolute)) {
                    if (!\in_array($name, self::IGNORED_DIRECTORIES, true) && ($this->includeVendor || $name !== 'vendor')) {
                        $pending[] = $relative . '/';
                    }
                } elseif (\is_file($absolute)) {
                    $files[] = [$relative, $absolute];
                }
            }
        }
        \usort($files, static fn (array $a, array $b): int => \strcmp($a[0], $b[0]));

        return $files;
    }

    /**
     * @return list<CryptoCandidate>
     */
    private function lineCandidates(string $file, string $content, bool $testOrExample): array
    {
        $candidates = [];
        $counts = [];
        $inPrivateKey = false;

        $lines = \preg_split('/\r\n|\n|\r/', $content);
        if ($lines === false) {
            return [self::notExamined($file, null, \basename($file), 'Not examined: the file cannot be split into lines', $testOrExample)];
        }
        foreach ($lines as $index => $line) {
            [$source, $keyBegins, $inPrivateKey] = self::withoutPrivateKey($line, $inPrivateKey);
            if ($keyBegins) {
                $candidates[] = new CryptoCandidate($file, $index + 1, 'private-key-block', 'unknown', '[private key block]', 'A private key in a file: do not copy it; tell a person', $testOrExample);
            }
            if (\strlen($source) > self::MAX_LINE_BYTES) {
                $candidates[] = self::notExamined($file, $index + 1, '[long line]', 'Not examined: the line is too long. Search it by hand', $testOrExample);
                continue;
            }

            foreach (CryptoPatterns::PATTERNS as $pattern) {
                $count = $counts[$pattern['id']] ?? 0;
                if ($count > $this->maxPerPattern) {
                    continue;
                }
                if (\preg_match($pattern['regex'], $source, $match) === 1) {
                    $counts[$pattern['id']] = $count + 1;
                    if ($count === $this->maxPerPattern) {
                        $candidates[] = self::notExamined($file, $index + 1, '[more: ' . $pattern['id'] . ']', 'Not listed: more matches of this pattern from this line on. Search the rest of the file by hand or raise maxPerPattern', $testOrExample);
                        continue;
                    }
                    $candidates[] = new CryptoCandidate($file, $index + 1, $pattern['id'], $pattern['family'], \trim(\substr($match[0], 0, 80)), $pattern['hint'], $testOrExample);
                }
            }
        }

        return $candidates;
    }

    /**
     * Removes private key text from a line and keeps the source around it.
     *
     * @return array{string, bool, bool} source outside the key, whether a key begins here, whether it goes on after the line
     */
    private static function withoutPrivateKey(string $line, bool $inPrivateKey): array
    {
        $source = '';
        if ($inPrivateKey) {
            if (\preg_match(self::PRIVATE_KEY_END, $line, $end, \PREG_OFFSET_CAPTURE) === 1) {
                $before = \substr($line, 0, $end[0][1]);
                $source = \preg_match(self::PRIVATE_KEY_BODY, $before) === 1 ? '' : $before . ' ';
                $line = \substr($line, $end[0][1] + \strlen($end[0][0]));
            } elseif (\preg_match(self::PRIVATE_KEY_BODY, $line) === 1) {
                return [\preg_match(self::ALGORITHM_ONLY, $line) === 1 ? $line : '', false, true];
            }
            // otherwise the marker was only mentioned, e.g. in a comment, or the block has no end: do not hide the code
        }

        $begins = false;
        $offset = 0;
        while (\preg_match(self::PRIVATE_KEY_BEGIN, $line, $begin, \PREG_OFFSET_CAPTURE, $offset) === 1) {
            $begins = true;
            $source .= \substr($line, $offset, $begin[0][1] - $offset) . ' ';
            $offset = $begin[0][1] + \strlen($begin[0][0]);
            if (\preg_match(self::PRIVATE_KEY_END, $line, $end, \PREG_OFFSET_CAPTURE, $offset) !== 1) {
                $rest = \substr($line, $offset);

                return [$source . (\preg_match(self::PRIVATE_KEY_BODY, $rest) === 1 ? '' : $rest), true, true];
            }
            $between = \substr($line, $offset, $end[0][1] - $offset);
            // key text holds no parenthesis: this is code between two mentioned markers
            $source .= \str_contains($between, '(') ? $between . ' ' : '';
            $offset = $end[0][1] + \strlen($end[0][0]);
        }

        return [$source . \substr($line, $offset), $begins, false];
    }

    private static function isPhpWithoutExtension(string $name, string $absolute): bool
    {
        if (\str_contains($name, '.')) {
            return false;
        }
        $start = \is_readable($absolute) ? \file_get_contents($absolute, false, null, 0, 256) : false;

        // unknown if it cannot be read: true, so that it is reported as not examined
        return $start === false || \preg_match(self::PHP_START, $start) === 1;
    }

    private static function notExamined(string $file, ?int $line, string $term, string $hint, bool $testOrExample): CryptoCandidate
    {
        return new CryptoCandidate($file, $line, self::NOT_EXAMINED, 'unknown', $term, $hint, $testOrExample);
    }

    /**
     * @return list<CryptoCandidate>
     */
    private static function composerCandidates(string $file, string $content, bool $testOrExample): array
    {
        try {
            $data = \json_decode($content, true, 64, \JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return [self::notExamined($file, null, \basename($file), 'Not examined: the file is not valid JSON, so its libraries are not listed', $testOrExample)];
        }
        if (!\is_array($data)) {
            return [];
        }

        $found = [];
        if (\str_ends_with($file, 'composer.lock')) {
            foreach (['packages', 'packages-dev'] as $section) {
                foreach (\is_array($data[$section] ?? null) ? $data[$section] : [] as $package) {
                    if (\is_array($package) && \is_string($package['name'] ?? null)) {
                        $found[\strtolower($package['name'])] = \is_string($package['version'] ?? null) ? $package['version'] : null;
                    }
                }
            }
        } else {
            foreach (['require', 'require-dev'] as $section) {
                foreach (\is_array($data[$section] ?? null) ? $data[$section] : [] as $name => $constraint) {
                    $found[\strtolower((string) $name)] = \is_string($constraint) ? $constraint : null;
                }
            }
        }

        $candidates = [];
        foreach ($found as $name => $version) {
            if (isset(CryptoPatterns::LIBRARIES[$name])) {
                $candidates[] = new CryptoCandidate(
                    $file,
                    null,
                    'crypto-library',
                    'unknown',
                    $name,
                    CryptoPatterns::LIBRARIES[$name] . '; check the resolved version and how the code uses it',
                    $testOrExample,
                    $name,
                    $version,
                );
            }
        }

        return $candidates;
    }
}
