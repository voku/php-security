<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Tests\Unit;

use PHPUnit\Framework\TestCase;
use voku\PhpSecurity\Crypto\Inventory\CryptoCandidate;
use voku\PhpSecurity\Crypto\Inventory\CryptoPatterns;
use voku\PhpSecurity\Crypto\Inventory\CryptoScanner;
use voku\PhpSecurity\Crypto\Inventory\CryptoScanResult;

final class CryptoScannerTest extends TestCase
{
    /** @var list<string> */
    private array $roots = [];

    protected function tearDown(): void
    {
        foreach ($this->roots as $root) {
            self::remove($root);
        }
    }

    public function testFindsClassicalPublicKeyUseInPhp(): void
    {
        $result = $this->scan([
            'src/Rsa.php' => "<?php\nopenssl_private_decrypt(\$enc, \$out, \$priv);\nopenssl_seal(\$d, \$s, \$k, [\$pub], 'aes-256-gcm', \$iv);\n",
            'src/Sodium.php' => "<?php\n\$c = sodium_crypto_box_seal(\$m, \$pk);\n\$sig = sodium_crypto_sign_detached(\$m, \$sk);\n",
            'src/Ec.php' => "<?php\nuse phpseclib3\\Crypt\\EC;\n\$k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC]);\n",
            'src/Derive.php' => "<?php\n\$s = openssl_pkey_derive(\$peer, \$priv);\n",
            'src/Dsa.php' => "<?php\nuse phpseclib3\\Crypt\\DSA;\n",
            'src/Token.php' => "<?php\nJWT::encode(\$payload, \$key, 'RS256');\nuse Lcobucci\\JWT\\Signer\\Eddsa;\n",
            'config/packages/lexik_jwt_authentication.yaml' => "lexik_jwt_authentication:\n    signature_algorithm: ES256\n",
            'src/Saml.php' => "<?php\n\$s['security']['signatureAlgorithm'] = XMLSecurityKey::RSA_SHA256;\n",
            'src/Mail.php' => "<?php\n\$signer = new DkimSigner(\$key, 'example.org', 's1');\n",
            'src/Http.php' => "<?php\ncurl_setopt(\$ch, CURLOPT_PINNEDPUBLICKEY, \$pin);\n",
        ]);

        self::assertContains('rsa', self::patternsIn($result, 'src/Rsa.php'));
        self::assertContains('crypto-api', self::patternsIn($result, 'src/Rsa.php'));
        self::assertSame([2, 3], \array_map(static fn (CryptoCandidate $c): ?int => $c->line, \array_values(\array_filter($result->inFile('src/Rsa.php'), static fn (CryptoCandidate $c): bool => $c->pattern === 'rsa'))));
        self::assertContains('ecdh', self::patternsIn($result, 'src/Sodium.php'));
        self::assertContains('eddsa', self::patternsIn($result, 'src/Sodium.php'));
        self::assertContains('ecdsa', self::patternsIn($result, 'src/Ec.php'));
        self::assertContains('ecdh', self::patternsIn($result, 'src/Derive.php'));
        self::assertContains('dsa', self::patternsIn($result, 'src/Dsa.php'));
        self::assertContains('rsa', self::patternsIn($result, 'src/Token.php'));
        self::assertContains('eddsa', self::patternsIn($result, 'src/Token.php'));
        self::assertContains('ecdsa', self::patternsIn($result, 'config/packages/lexik_jwt_authentication.yaml'));
        self::assertContains('token-signing', self::patternsIn($result, 'config/packages/lexik_jwt_authentication.yaml'));
        self::assertContains('saml-xmlsig', self::patternsIn($result, 'src/Saml.php'));
        self::assertContains('mail-signing', self::patternsIn($result, 'src/Mail.php'));
        self::assertContains('tls-config', self::patternsIn($result, 'src/Http.php'));
    }

    public function testOrdinaryWordsAndSymmetricCryptoAreNotClassicalAlgorithms(): void
    {
        $result = $this->scan([
            'words.php' => "<?php\n// universal parsable traversal, the adversary reversal, swing and wingspan\n\$dhl = 'DHL';\n",
            'symmetric.php' => "<?php\nsodium_crypto_secretbox(\$m, \$n, \$k);\nsodium_crypto_aead_xchacha20poly1305_ietf_encrypt(\$m, \$a, \$n, \$k);\npassword_hash(\$p, PASSWORD_ARGON2ID);\nhash_hmac('sha256', \$d, \$k);\n",
        ]);

        self::assertSame([], self::patternsIn($result, 'words.php'));
        self::assertSame(['crypto-api'], \array_values(\array_unique(self::patternsIn($result, 'symmetric.php'))));
    }

    public function testPostQuantumAndHybridNamesAreNotClassical(): void
    {
        $result = $this->scan([
            'pq.php' => "<?php\n[\$ct, \$ss] = sodium_crypto_kem_enc(\$pk);\n[\$sk, \$pk] = Compat::xwing_keygen();\n\$alg = 'ML-DSA-65';\n\$s = 'SLH-DSA-SHA2-128s';\n",
            'nginx.conf' => "ssl_ecdh_curve X25519MLKEM768:X25519;\n",
            'sshd_config.conf' => "KexAlgorithms mlkem768x25519-sha256\n",
        ]);

        $pq = self::patternsIn($result, 'pq.php');
        self::assertContains('post-quantum', $pq);
        self::assertNotContains('dsa', $pq);
        self::assertNotContains('ecdh', $pq);
        self::assertSame(['post-quantum'], \array_values(\array_unique(\array_diff(self::patternsIn($result, 'sshd_config.conf'), ['crypto-api']))));
        // the hybrid group is post-quantum; the classical fallback after the colon is still worth reading
        self::assertContains('post-quantum', self::patternsIn($result, 'nginx.conf'));
    }

    public function testSecretAndKeyFilesAreReportedByNameAndNeverOpened(): void
    {
        $result = $this->scan([
            '.env' => "JWT_ALGO=RS256\nJWT_SECRET=hunter2-hunter2\n",
            '.env.local' => "MAILER_DKIM=on\n",
            'auth.json' => '{"github-oauth": {"github.com": "token-value"}}',
            'storage/oauth-private.key' => "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n",
            'config/jwt/public.pem' => "-----BEGIN PUBLIC KEY-----\nRSA\n",
            'deploy/id_ed25519' => 'secret',
        ]);

        self::assertSame(['secret-file'], self::patternsIn($result, '.env'));
        self::assertSame(['secret-file'], self::patternsIn($result, '.env.local'));
        self::assertSame(['secret-file'], self::patternsIn($result, 'auth.json'));
        self::assertSame(['key-file'], self::patternsIn($result, 'storage/oauth-private.key'));
        self::assertSame(['key-file'], self::patternsIn($result, 'config/jwt/public.pem'));
        self::assertSame(['key-file'], self::patternsIn($result, 'deploy/id_ed25519'));
        self::assertSame(0, $result->filesScanned);

        $json = \json_encode($result->toArray(), \JSON_THROW_ON_ERROR);
        foreach (['hunter2', 'token-value', 'MIIE', 'RS256'] as $secret) {
            self::assertStringNotContainsString($secret, $json);
        }
    }

    public function testPrivateKeyBlockIsReportedByLocationOnly(): void
    {
        $result = $this->scan([
            'config/keys.php' => "<?php\n\$key = <<<KEY\n-----BEGIN RSA PRIVATE KEY-----\nMIIEsecretRSAbodyES256\n-----END RSA PRIVATE KEY-----\nKEY;\nopenssl_sign(\$d, \$s, \$key);\n",
        ]);

        $candidates = $result->inFile('config/keys.php');
        self::assertSame('private-key-block', $candidates[0]->pattern);
        self::assertSame(3, $candidates[0]->line);
        self::assertSame(['private-key-block', 'crypto-api'], self::patternsIn($result, 'config/keys.php'));
        self::assertSame(7, $candidates[1]->line);
        self::assertStringNotContainsString('MIIE', \json_encode($result->toArray(), \JSON_THROW_ON_ERROR));
    }

    public function testCandidatesHoldOnlyTheMatchedTerm(): void
    {
        $result = $this->scan(['a.php' => "<?php \$password = 'hunter2'; \$token = JWT::encode(\$claims, \$apiSecret, 'RS256');\n"]);

        $terms = \array_map(static fn (CryptoCandidate $c): string => $c->term, $result->inFile('a.php'));
        self::assertContains('RS256', $terms);
        self::assertStringNotContainsString('hunter2', \json_encode($result->toArray(), \JSON_THROW_ON_ERROR));
        foreach ($terms as $term) {
            self::assertLessThanOrEqual(80, \strlen($term));
        }
    }

    public function testComposerManifestAndLockList(): void
    {
        $result = $this->scan([
            'composer.json' => '{"require": {"php": "^8.3", "Firebase/PHP-JWT": "^6.10", "phpseclib/phpseclib": "~3.0", "monolog/monolog": "^3.0"}, "require-dev": {"onelogin/php-saml": "^4.2"}}',
            'composer.lock' => '{"packages": [{"name": "firebase/php-jwt", "version": "v6.10.1", "description": "RS256 ES256"}, {"name": "psr/log", "version": "3.0.0"}], "packages-dev": [{"name": "onelogin/php-saml", "version": "4.2.0"}]}',
        ]);

        $libraries = \array_map(
            static fn (CryptoCandidate $c): string => $c->file . ':' . $c->library . '@' . $c->version,
            $result->byPattern('crypto-library'),
        );
        \sort($libraries);
        self::assertSame([
            'composer.json:firebase/php-jwt@^6.10',
            'composer.json:onelogin/php-saml@^4.2',
            'composer.json:phpseclib/phpseclib@~3.0',
            'composer.lock:firebase/php-jwt@v6.10.1',
            'composer.lock:onelogin/php-saml@4.2.0',
        ], $libraries);
        // the lock file is listed for its libraries only; descriptions inside it are noise
        self::assertSame(['crypto-library', 'crypto-library'], self::patternsIn($result, 'composer.lock'));
    }

    public function testInvalidComposerFilesAreIgnored(): void
    {
        $result = $this->scan(['composer.json' => '{not json', 'sub/composer.lock' => '[]']);

        self::assertSame([], $result->byPattern('crypto-library'));
        self::assertSame(['not-examined'], self::patternsIn($result, 'composer.json'));
    }

    public function testVendorIsSkippedUnlessAskedAndRepeatsAreCapped(): void
    {
        $files = [
            'vendor/lib/Rsa.php' => "<?php openssl_public_encrypt(\$a, \$b, \$c);\n",
            'node_modules/x/a.php' => "<?php openssl_public_encrypt(\$a, \$b, \$c);\n",
            'src/Many.php' => "<?php\n" . \str_repeat("openssl_public_encrypt(\$a, \$b, \$c);\n", 30),
        ];

        $default = $this->scan($files);
        self::assertSame([], $default->inFile('vendor/lib/Rsa.php'));
        self::assertSame([], $default->inFile('node_modules/x/a.php'));
        self::assertCount(20, \array_filter($default->inFile('src/Many.php'), static fn (CryptoCandidate $c): bool => $c->pattern === 'rsa'));

        $withVendor = $this->scan($files, new CryptoScanner(includeVendor: true, maxPerPattern: 3));
        self::assertContains('rsa', self::patternsIn($withVendor, 'vendor/lib/Rsa.php'));
        self::assertSame([], $withVendor->inFile('node_modules/x/a.php'));
        self::assertCount(3, \array_filter($withVendor->inFile('src/Many.php'), static fn (CryptoCandidate $c): bool => $c->pattern === 'rsa'));
    }

    public function testTestsAndExamplesAreMarkedAndOrderIsStable(): void
    {
        $result = $this->scan([
            'tests/Unit/RsaTest.php' => "<?php openssl_public_encrypt(\$a, \$b, \$c);\n",
            'src/Rsa.php' => "<?php openssl_public_encrypt(\$a, \$b, \$c);\n",
            'docs/example.php' => "<?php openssl_public_encrypt(\$a, \$b, \$c);\n",
        ]);

        self::assertSame(['docs/example.php', 'src/Rsa.php', 'tests/Unit/RsaTest.php'], \array_values(\array_unique(\array_map(static fn (CryptoCandidate $c): string => $c->file, $result->candidates))));
        self::assertTrue($result->inFile('tests/Unit/RsaTest.php')[0]->testOrExample);
        self::assertTrue($result->inFile('docs/example.php')[0]->testOrExample);
        self::assertFalse($result->inFile('src/Rsa.php')[0]->testOrExample);
        self::assertSame(3, $result->filesScanned);
    }

    public function testBinaryAndLargeFilesAreReportedAsNotExaminedAndUnknownTypesAreSkipped(): void
    {
        $result = $this->scan([
            'bin.php' => "\0\0RSA",
            'big.php' => \str_repeat('RSA ', 400),
            'image.png' => 'RSA',
            'README.md' => 'We use RSA.',
        ], new CryptoScanner(maxFileBytes: 1000));

        self::assertSame(['not-examined'], self::patternsIn($result, 'bin.php'));
        self::assertSame(['not-examined'], self::patternsIn($result, 'big.php'));
        self::assertCount(2, $result->candidates);
        self::assertSame(0, $result->filesScanned);
    }

    public function testLongLinesAreReportedByLocationOnly(): void
    {
        $result = $this->scan(['a.php' => "<?php\n/* " . \str_repeat('hunter2 ', 600) . "*/ openssl_public_encrypt(\$a, \$b, \$c);\n"]);

        self::assertSame(['not-examined'], self::patternsIn($result, 'a.php'));
        self::assertSame(2, $result->candidates[0]->line);
        self::assertStringNotContainsString('hunter2', \json_encode($result->toArray(), \JSON_THROW_ON_ERROR));
    }

    public function testCappedMatchesAreReportedOnce(): void
    {
        $result = $this->scan(
            ['a.php' => "<?php\n" . \str_repeat("\$x = 'RS256';\n", 5), 'exact.php' => "<?php\n" . \str_repeat("\$x = 'RS256';\n", 3)],
            new CryptoScanner(maxPerPattern: 3),
        );

        self::assertSame(['rsa', 'rsa', 'rsa', 'not-examined'], self::patternsIn($result, 'a.php'));
        self::assertSame(5, $result->byPattern('not-examined')[0]->line);
        self::assertSame(['rsa', 'rsa', 'rsa'], self::patternsIn($result, 'exact.php'));
    }

    public function testFindsCallsWithTheParenthesisOnTheNextLine(): void
    {
        $result = $this->scan(['a.php' => "<?php\nopenssl_sign\n    (\$data, \$signature, \$key);\nsodium_crypto_secretbox\r\n(\$m, \$n, \$k);\n"]);

        self::assertSame(['crypto-api', 'crypto-api'], self::patternsIn($result, 'a.php'));
        self::assertSame([2, 4], \array_map(static fn (CryptoCandidate $c): ?int => $c->line, $result->candidates));
    }

    public function testFindsLessCommonWaysToCallAFunction(): void
    {
        $result = $this->scan(['a.php' => \implode("\n", [
            '<?php',
            'use function openssl_sign as s;',
            'OpenSSL_Public_Encrypt($a, $b, $c);',
            'openssl_verify /* hunter2 */ ($a, $b, $c);',
            "array_map('openssl_sign', \$x);",
            'Sodium_Crypto_Box_Seal($m, $k);',
            'openssl_verify // hunter2',
            '($a, $b, $c);',
            '$padding = OPENSSL_PKCS1_PADDING;',
            "\$f = 'OpenSSL_Sign';",
            'use function OpenSSL_Sign as',
            '$x = OPENSSL_CIPHER_AES_128_CBC // hunter2',
        ])]);

        $lines = static fn (string $pattern): array => \array_map(static fn (CryptoCandidate $c): ?int => $c->line, $result->byPattern($pattern));
        self::assertSame([2, 3, 4, 5, 6, 7, 10, 11], $lines('crypto-api'));
        self::assertSame([3, 9], $lines('rsa'));
        self::assertSame([6], $lines('ecdh'));
        self::assertStringNotContainsString('hunter2', \json_encode($result->toArray(), \JSON_THROW_ON_ERROR));
    }

    public function testFindsPhpFilesWithUnusualNames(): void
    {
        $result = $this->scan([
            'bin/console' => "#!/usr/bin/env php\n<?php\nopenssl_sign(\$a, \$b, \$c);\n",
            'old.php5' => "<?php\nopenssl_sign(\$a, \$b, \$c);\n",
            'plain' => "<?php openssl_sign(\$a, \$b, \$c);\n",
            'short' => "\xEF\xBB\xBF<?= openssl_sign(\$a, \$b, \$c);\n",
            'LICENSE' => "openssl_sign(\n",
            'run' => "#!/bin/bash\nopenssl_sign(\n",
        ]);

        self::assertSame(['bin/console', 'old.php5', 'plain', 'short'], \array_map(static fn (CryptoCandidate $c): string => $c->file, $result->candidates));
        self::assertSame(4, $result->filesScanned);
    }

    public function testSecretFilesWithUnusualNamesAreNotOpened(): void
    {
        $content = "<?php openssl_sign(\$a, \$b, \$c);\n";
        $result = $this->scan(['secrets.php5' => $content, 'config/secrets' => $content, 'passwords' => $content]);

        self::assertSame(['secret-file', 'secret-file', 'secret-file'], \array_map(static fn (CryptoCandidate $c): string => $c->pattern, $result->candidates));
        self::assertSame(0, $result->filesScanned);
    }

    public function testUnreadableFilesWithoutExtensionAreReported(): void
    {
        if (\function_exists('posix_geteuid') && \posix_geteuid() === 0) {
            self::markTestSkipped('Permissions are not enforced for root.');
        }
        $root = $this->tree(['console' => '<?php']);
        \chmod($root . '/console', 0);

        self::assertSame(['not-examined'], self::patternsIn((new CryptoScanner())->scan($root), 'console'));
    }

    public function testLineNumbersWithMultibyteCharacters(): void
    {
        $result = $this->scan(['a.php' => "<?php\n// \u{C5}\u{C5}\r\n// \f\ropenssl_sign(\$a, \$b, \$c);\n"]);

        self::assertSame(4, $result->candidates[0]->line);
    }

    public function testAlgorithmNamesAfterAKeyMarkerAreNotHidden(): void
    {
        $result = $this->scan(['a.php' => "<?php\n// -----BEGIN PRIVATE KEY-----\n'RS256',\n'ES256',\n"]);

        self::assertSame(['private-key-block', 'rsa', 'ecdsa'], self::patternsIn($result, 'a.php'));
    }

    public function testManyKeyMarkersInOneLineAreFast(): void
    {
        $line = \str_repeat('-----BEGIN PRIVATE KEY----------END PRIVATE KEY-----', 100_000);
        $start = \hrtime(true);
        $result = $this->scan(['a.php' => "<?php\n" . $line], new CryptoScanner(maxFileBytes: 10_000_000));

        self::assertContains('private-key-block', self::patternsIn($result, 'a.php'));
        self::assertLessThan(5.0, (\hrtime(true) - $start) / 1e9);
    }

    public function testPrivateKeyMarkerWithoutABlockDoesNotHideLaterCode(): void
    {
        $result = $this->scan([
            'comment.php' => "<?php\n// Recognizes -----BEGIN PRIVATE KEY-----\n\nopenssl_public_encrypt(\$a, \$b, \$c);\n// until -----END PRIVATE KEY-----\n",
            'truncated.php' => "<?php\n\$k = '-----BEGIN PRIVATE KEY-----\nMIIE/RS256/x+y==\n';\nopenssl_public_encrypt(\$a, \$b, \$c);\n",
        ]);

        self::assertSame(['private-key-block', 'rsa', 'crypto-api'], self::patternsIn($result, 'comment.php'));
        self::assertSame(['private-key-block', 'rsa', 'crypto-api'], self::patternsIn($result, 'truncated.php'));
        self::assertSame(5, $result->inFile('truncated.php')[1]->line);
    }

    public function testQuotedAndEncryptedPrivateKeyBodiesAreNotMatched(): void
    {
        $result = $this->scan([
            'quoted.php' => "<?php\n\$k = \"-----BEGIN PRIVATE KEY-----\\n\"\n    . \"MIIE/RS256/x+y==\\n\"\n    . \"ES256/DSA=\\n\"\n    . \"-----END PRIVATE KEY-----\";\n",
            'encrypted.yaml' => "key: |\n  -----BEGIN RSA PRIVATE KEY-----\n  Proc-Type: 4,ENCRYPTED\n  DEK-Info: AES-128-CBC,00FF\n\n  MIIE/RS256/x+y==\n  -----END RSA PRIVATE KEY-----\n",
        ]);

        self::assertSame(['private-key-block'], self::patternsIn($result, 'quoted.php'));
        self::assertSame(['private-key-block'], self::patternsIn($result, 'encrypted.yaml'));
    }

    public function testSourceNextToPrivateKeyMarkersIsScanned(): void
    {
        $result = $this->scan([
            'inline.php' => "<?php\n\$key = \"-----BEGIN PRIVATE KEY-----\\nMIIE/RS256/x==\\n-----END PRIVATE KEY-----\"; openssl_sign(\$d, \$s, \$key);\n",
            'before.php' => "<?php\nopenssl_sign(\$d, \$s, '-----BEGIN PRIVATE KEY-----\nMIIE/RS256/x==\n-----END PRIVATE KEY-----');\n",
            'end.php' => "<?php\n\$key = '-----BEGIN PRIVATE KEY-----\nMIIE/RS256/x==\n-----END PRIVATE KEY-----'; openssl_sign(\$d, \$s, \$key);\n",
            'check.php' => "<?php\nif (str_contains(\$k, '-----BEGIN PRIVATE KEY-----')) { openssl_sign(\$d, \$s, \$k); }\n",
            'both.php' => "<?php\n\$ok = str_contains(\$k, '-----BEGIN PRIVATE KEY-----') && openssl_sign(\$d, \$s, \$k) && str_contains(\$k, '-----END PRIVATE KEY-----');\n",
        ]);

        foreach (['inline.php' => 2, 'before.php' => 2, 'end.php' => 4, 'check.php' => 2, 'both.php' => 2] as $file => $line) {
            self::assertSame(['private-key-block', 'crypto-api'], self::patternsIn($result, $file), $file);
            self::assertSame($line, $result->inFile($file)[1]->line, $file);
        }
        self::assertStringNotContainsString('MIIE', \json_encode($result->toArray(), \JSON_THROW_ON_ERROR));
    }

    public function testInaccessibleEntriesAreReportedAndTheScanContinues(): void
    {
        $code = "<?php openssl_sign(\$d, \$s, \$k);\n";
        $root = $this->tree(['a/closed/x.php' => $code, 'a/listed/x.php' => $code, 'a/file.php' => $code, 'z.php' => $code]);
        $modes = ['a/closed' => 0o000, 'a/listed' => 0o400, 'a/file.php' => 0o000];
        foreach ($modes as $path => $mode) {
            \chmod($root . '/' . $path, $mode);
        }

        try {
            if (\is_readable($root . '/a/closed')) {
                self::markTestSkipped('Permissions are not enforced for this user.');
            }
            $result = (new CryptoScanner())->scan($root);
        } finally {
            foreach (\array_keys($modes) as $path) {
                \chmod($root . '/' . $path, 0o700);
            }
        }

        self::assertSame(
            ['a/closed', 'a/file.php', 'a/listed/x.php'],
            \array_map(static fn (CryptoCandidate $c): string => $c->file, $result->byPattern('not-examined')),
        );
        self::assertSame(['crypto-api'], self::patternsIn($result, 'z.php'));
        self::assertSame(1, $result->filesScanned);
    }

    public function testNumericFileNamesAreAccepted(): void
    {
        $root = $this->tree(['a.php' => "<?php\n"]);
        \file_put_contents($root . '/123', 'RSA');

        self::assertSame([], (new CryptoScanner())->scan($root)->candidates);
    }

    public function testSecretDataFilesAreRecognizedByCommonNames(): void
    {
        $secret = ['credentials', 'credentials.ini', 'config/db-credentials.yml', 'config/secrets.prod.yaml', 'app_secret.toml', 'passwords.xml', 'service-account-prod.json', '.my.cnf'];
        $open = ['src/Credentials.php', 'src/SecretStore.php', 'secretary.yaml', 'config/app.ini'];
        $result = $this->scan(\array_fill_keys([...$secret, ...$open], "RS256\n"));

        foreach ($secret as $file) {
            self::assertSame(['secret-file'], self::patternsIn($result, $file), $file);
        }
        foreach ($open as $file) {
            self::assertSame(['rsa'], self::patternsIn($result, $file), $file);
        }
        self::assertSame(\count($open), $result->filesScanned);
    }

    public function testSymlinksAreNotFollowed(): void
    {
        $outside = $this->tree(['secret.php' => "<?php openssl_public_encrypt(\$a, \$b, \$c);\n"]);
        $root = $this->tree(['src/a.php' => "<?php\n"]);
        if (!@\symlink($outside, $root . '/linked') || !@\symlink($outside . '/secret.php', $root . '/src/link.php')) {
            self::markTestSkipped('Symlinks are not available.');
        }

        $result = (new CryptoScanner())->scan($root);

        self::assertSame([], $result->candidates);
    }

    public function testRejectsMissingDirectoryAndInvalidLimits(): void
    {
        try {
            (new CryptoScanner())->scan(__DIR__ . '/does-not-exist');
            self::fail('Expected a missing directory to be rejected.');
        } catch (\InvalidArgumentException) {
            self::addToAssertionCount(1);
        }

        $this->expectException(\InvalidArgumentException::class);
        new CryptoScanner(maxPerPattern: 0);
    }

    public function testEveryPatternCompilesAndLibraryNamesAreLowercase(): void
    {
        foreach (CryptoPatterns::PATTERNS as $pattern) {
            self::assertNotFalse(\preg_match($pattern['regex'], ''), $pattern['id']);
        }
        foreach (\array_keys(CryptoPatterns::LIBRARIES) as $name) {
            self::assertSame(\strtolower($name), $name);
        }
    }

    /**
     * @param array<string, string> $files
     */
    private function scan(array $files, ?CryptoScanner $scanner = null): CryptoScanResult
    {
        return ($scanner ?? new CryptoScanner())->scan($this->tree($files));
    }

    /**
     * @param array<string, string> $files
     */
    private function tree(array $files): string
    {
        $root = \sys_get_temp_dir() . '/php-security-scan-' . \bin2hex(\random_bytes(6));
        \mkdir($root);
        $this->roots[] = $root;
        foreach ($files as $name => $content) {
            $path = $root . '/' . $name;
            if (!\is_dir(\dirname($path))) {
                \mkdir(\dirname($path), 0o777, true);
            }
            \file_put_contents($path, $content);
        }

        return $root;
    }

    /**
     * @return list<string>
     */
    private static function patternsIn(CryptoScanResult $result, string $file): array
    {
        return \array_map(static fn (CryptoCandidate $c): string => $c->pattern, $result->inFile($file));
    }

    private static function remove(string $path): void
    {
        if (\is_link($path) || \is_file($path)) {
            \unlink($path);

            return;
        }
        $entries = \scandir($path);
        foreach ($entries === false ? [] : $entries as $entry) {
            if ($entry !== '.' && $entry !== '..') {
                self::remove($path . '/' . $entry);
            }
        }
        \rmdir($path);
    }
}
