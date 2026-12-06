<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Crypto\Inventory;

/**
 * Lists places in a PHP project that mention public-key cryptography, so a person or an agent knows where to read.
 * It never decides what a use is.
 *
 * It does not open files that usually hold secrets (.env, auth.json, private key files, keystores): they are reported
 * by name. A private key block inside a scanned file is reported by location only. A candidate holds only the matched
 * term, never the rest of the line. Symlinks are not followed.
 */
final readonly class CryptoScanner
{
    private const string KEY_FILE = '/(?:\.(?:pem|key|crt|cer|der|p8|p12|pfx|jks|keystore|pub|asc|gpg)|(?:^|\/)id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?)$/i';

    private const string SECRET_FILE = '/(?:^|\/)(?:\.env(?:\.[^\/]*)?|auth\.json|\.npmrc|\.netrc|[^\/]*\.tfvars(?:\.json)?|[^\/]*\.tfstate(?:\.backup)?|credentials(?:\.json)?|secrets?\.(?:ya?ml|json|env|php))$/i';

    private const string TEXT_FILE = '/\.(?:php|phtml|inc|module|install|theme|twig|ya?ml|neon|xml|ini|conf|cnf|json|toml|sh)(?:\.dist)?$|(?:^|\/)(?:Dockerfile[^\/]*|\.htaccess)$/i';

    private const string TEST_PATH = '/(?:^|\/)(?:tests?|Tests?|spec|fixtures?|Fixtures?|examples?|docs?)\//';

    private const string PRIVATE_KEY_BEGIN = '/-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----/';

    private const string PRIVATE_KEY_END = '/-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----/';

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
        foreach ($this->files($root) as $relative => $absolute) {
            $testOrExample = \preg_match(self::TEST_PATH, $relative) === 1;
            $name = \basename($relative);

            if (\preg_match(self::SECRET_FILE, $relative) === 1) {
                $candidates[] = new CryptoCandidate($relative, null, 'secret-file', 'unknown', $name, 'Not opened: usually holds secrets. Check by hand whether it holds keys or algorithm settings', $testOrExample);
                continue;
            }
            if (\preg_match(self::KEY_FILE, $relative) === 1) {
                $candidates[] = new CryptoCandidate($relative, null, 'key-file', 'unknown', $name, 'Not opened: key or certificate file. Find its algorithm and size without printing private material', $testOrExample);
                continue;
            }
            $isComposer = $name === 'composer.json' || $name === 'composer.lock';
            if (!$isComposer && \preg_match(self::TEXT_FILE, $relative) !== 1) {
                continue;
            }

            $size = \filesize($absolute);
            if ($size === false || $size > $this->maxFileBytes) {
                continue;
            }
            $content = \file_get_contents($absolute);
            if ($content === false || \str_contains(\substr($content, 0, 8192), "\0")) {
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
     * @return \Generator<string, string> relative path => absolute path, sorted for stable output
     */
    private function files(string $root): \Generator
    {
        $includeVendor = $this->includeVendor;
        $iterator = new \RecursiveIteratorIterator(
            new \RecursiveCallbackFilterIterator(
                new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS | \FilesystemIterator::CURRENT_AS_FILEINFO),
                static function (\SplFileInfo $file) use ($includeVendor): bool {
                    if ($file->isLink()) {
                        return false;
                    }
                    if ($file->isDir()) {
                        $name = $file->getFilename();

                        return !\in_array($name, self::IGNORED_DIRECTORIES, true) && ($includeVendor || $name !== 'vendor');
                    }

                    return $file->isFile();
                },
            ),
        );

        $files = [];
        foreach ($iterator as $file) {
            if (!$file instanceof \SplFileInfo) {
                continue;
            }
            $absolute = $file->getPathname();
            $files[\str_replace('\\', '/', \substr($absolute, \strlen($root) + 1))] = $absolute;
        }
        \ksort($files, \SORT_STRING);

        yield from $files;
    }

    /**
     * @return list<CryptoCandidate>
     */
    private function lineCandidates(string $file, string $content, bool $testOrExample): array
    {
        $candidates = [];
        $counts = [];
        $inPrivateKey = false;

        $lines = \preg_split('/\R/', $content);
        foreach ($lines === false ? [] : $lines as $index => $line) {
            if ($inPrivateKey) {
                $inPrivateKey = \preg_match(self::PRIVATE_KEY_END, $line) !== 1;
                continue;
            }
            if (\preg_match(self::PRIVATE_KEY_BEGIN, $line) === 1) {
                $candidates[] = new CryptoCandidate($file, $index + 1, 'private-key-block', 'unknown', '[private key block]', 'A private key in a file: do not copy it; tell a person', $testOrExample);
                $inPrivateKey = \preg_match(self::PRIVATE_KEY_END, $line) !== 1;
                continue;
            }
            if (\strlen($line) > 4000) {
                continue;
            }

            foreach (CryptoPatterns::PATTERNS as $pattern) {
                if (($counts[$pattern['id']] ?? 0) >= $this->maxPerPattern) {
                    continue;
                }
                if (\preg_match($pattern['regex'], $line, $match) === 1) {
                    $counts[$pattern['id']] = ($counts[$pattern['id']] ?? 0) + 1;
                    $candidates[] = new CryptoCandidate($file, $index + 1, $pattern['id'], $pattern['family'], \trim(\substr($match[0], 0, 80)), $pattern['hint'], $testOrExample);
                }
            }
        }

        return $candidates;
    }

    /**
     * @return list<CryptoCandidate>
     */
    private static function composerCandidates(string $file, string $content, bool $testOrExample): array
    {
        try {
            $data = \json_decode($content, true, 64, \JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return [];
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
