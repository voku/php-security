<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use voku\PhpSecurity\Crypto\Decrypted;
use voku\PhpSecurity\Crypto\DecryptionFailed;
use voku\PhpSecurity\Crypto\EncryptionKey;
use voku\PhpSecurity\Crypto\Keyring;
use voku\PhpSecurity\Crypto\LegacyDecryptor;
use voku\PhpSecurity\Crypto\MigratingDecrypter;
use voku\PhpSecurity\Crypto\RsaPadding;
use voku\PhpSecurity\Crypto\RsaPrivateKeyDecryptor;
use voku\PhpSecurity\Crypto\SymmetricEncrypter;

final class CryptoTest extends TestCase
{
    private static ?\OpenSSLAsymmetricKey $rsaKey = null;

    private static ?EncryptionKey $key = null;

    public function testRoundTripWithContext(): void
    {
        $encrypter = self::encrypter();

        $value = $encrypter->encrypt('DE89370400440532013000', 'users.iban:42');

        self::assertStringStartsWith(SymmetricEncrypter::PREFIX, $value);
        self::assertMatchesRegularExpression('/^psec1\.[A-Za-z0-9_-]+$/D', $value);
        self::assertSame('DE89370400440532013000', $encrypter->decrypt($value, 'users.iban:42'));
        self::assertSame('', $encrypter->decrypt($encrypter->encrypt('', ''), ''));
        self::assertSame('2026-a', SymmetricEncrypter::keyIdOf($value));
    }

    public function testSamePlaintextEncryptsDifferently(): void
    {
        $encrypter = self::encrypter();

        self::assertNotSame($encrypter->encrypt('secret', ''), $encrypter->encrypt('secret', ''));
    }

    public function testWrongContextIsRejected(): void
    {
        $encrypter = self::encrypter();
        $value = $encrypter->encrypt('secret', 'users.iban:42');

        $this->expectException(DecryptionFailed::class);
        $encrypter->decrypt($value, 'users.iban:43');
    }

    public function testModifiedCiphertextIsRejected(): void
    {
        $encrypter = self::encrypter();
        $value = $encrypter->encrypt('secret', '');
        $last = $value[\strlen($value) - 2];
        $value[\strlen($value) - 2] = $last === 'A' ? 'B' : 'A';

        $this->expectException(DecryptionFailed::class);
        $encrypter->decrypt($value, '');
    }

    public function testSwappedKeyIdIsRejected(): void
    {
        $a = EncryptionKey::generate('a');
        $b = EncryptionKey::generate('b');
        $value = (new SymmetricEncrypter(new Keyring($a, $b)))->encrypt('secret', '');

        $raw = \base64_decode(\strtr(\substr($value, 6), '-_', '+/'), true);
        self::assertIsString($raw);
        $raw[1] = 'b';
        $forged = SymmetricEncrypter::PREFIX . \rtrim(\strtr(\base64_encode($raw), '+/', '-_'), '=');

        $this->expectException(DecryptionFailed::class);
        (new SymmetricEncrypter(new Keyring($a, $b)))->decrypt($forged, '');
    }

    public function testUnknownKeyIsRejected(): void
    {
        $value = self::encrypter()->encrypt('secret', '');

        $this->expectException(DecryptionFailed::class);
        (new SymmetricEncrypter(new Keyring(EncryptionKey::generate('2026-a'))))->decrypt($value, '');
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function malformedValues(): iterable
    {
        yield 'empty' => [''];
        yield 'no prefix' => ['abc'];
        yield 'prefix only' => ['psec1.'];
        yield 'invalid base64url' => ['psec1.a+b/'];
        yield 'impossible length' => ['psec1.AAAAA'];
        yield 'zero-length key id' => ['psec1.' . \str_repeat('A', 60)];
        yield 'too short' => ['psec1.BmEAAA'];
    }

    #[DataProvider('malformedValues')]
    public function testMalformedValuesAreRejected(string $value): void
    {
        self::assertNull(SymmetricEncrypter::keyIdOf($value));

        $this->expectException(DecryptionFailed::class);
        self::encrypter()->decrypt($value, '');
    }

    public function testKeyRotation(): void
    {
        $old = EncryptionKey::generate('2025');
        $new = EncryptionKey::generate('2026');
        $oldValue = (new SymmetricEncrypter(new Keyring($old)))->encrypt('secret', '');

        $rotated = new SymmetricEncrypter(new Keyring($new, $old));

        self::assertSame('secret', $rotated->decrypt($oldValue, ''));
        self::assertTrue($rotated->needsReencryption($oldValue));
        self::assertFalse($rotated->needsReencryption($rotated->encrypt('secret', '')));
        self::assertFalse($rotated->needsReencryption('not encrypted'));
    }

    public function testKeyValidationAndRedaction(): void
    {
        $key = EncryptionKey::generate('prod-2026.12_a');

        self::assertSame($key->bytes(), EncryptionKey::fromBase64('x', $key->toBase64())->bytes());
        self::assertSame(
            $key->bytes(),
            EncryptionKey::fromBase64('x', \rtrim(\strtr($key->toBase64(), '+/', '-_'), '='))->bytes(),
        );
        self::assertStringNotContainsString($key->toBase64(), \print_r($key, true));
        self::assertStringContainsString('[redacted]', \print_r($key, true));
        self::assertSame(['2026', '2025'], (new Keyring(EncryptionKey::generate('2026'), EncryptionKey::generate('2025')))->ids());

        foreach ([['', 32], ['bad id', 32], [\str_repeat('a', 65), 32], ['ok', 31], ['ok', 33]] as [$id, $length]) {
            try {
                new EncryptionKey($id, \str_repeat("\0", $length));
                self::fail('Expected an invalid key to be rejected.');
            } catch (\InvalidArgumentException) {
                self::addToAssertionCount(1);
            }
        }
    }

    public function testKeyBytesAreNotShown(): void
    {
        // printable, so that no output escapes them
        $bytes = 'abcdefghijklmnopqrstuvwxyz012345';
        $key = new EncryptionKey('k', $bytes);
        self::assertSame($bytes, $key->bytes());

        foreach ([$key, new Keyring($key), new SymmetricEncrypter(new Keyring($key))] as $object) {
            \ob_start();
            \var_dump($object);
            $output = (string) \ob_get_clean();
            $output .= \print_r($object, true) . \var_export($object, true) . \json_encode($object) . \print_r((array) $object, true);
            self::assertStringNotContainsString($bytes, $output);
        }
        self::assertNotContains($bytes, (array) $key);
    }

    public function testKeyBytesAreNotInStackTraces(): void
    {
        $previous = \ini_set('zend.exception_ignore_args', '0');
        try {
            foreach ([
                static fn () => new EncryptionKey('bad id', 'top secret bytes'),
                static fn () => EncryptionKey::fromBase64('k', 'top secret bytes'),
                static fn () => new RsaPrivateKeyDecryptor('top secret bytes', 'top secret bytes'),
            ] as $create) {
                try {
                    $create();
                    self::fail('Expected an exception.');
                } catch (\InvalidArgumentException $e) {
                    self::assertStringContainsString('SensitiveParameterValue', $e->getTraceAsString());
                    self::assertStringNotContainsString('top secret', $e->getTraceAsString() . \print_r($e->getTrace()[0], true));
                }
            }
        } finally {
            \ini_set('zend.exception_ignore_args', (string) $previous);
        }
    }

    public function testDecryptedValuesCannotBeSerialized(): void
    {
        $this->expectException(\LogicException::class);
        \serialize(new Decrypted('secret', false, false));
    }

    public function testEveryByteOfTheNonceIsRandom(): void
    {
        $seen = [];
        for ($i = 0; $i < 50; ++$i) {
            $value = self::goldenEncrypter()->encrypt('x', '');
            $raw = \base64_decode(\strtr(\substr($value, \strlen(SymmetricEncrypter::PREFIX)), '-_', '+/'), true);
            self::assertIsString($raw);
            foreach (\str_split(\substr($raw, 12, 24)) as $position => $byte) {
                $seen[$position][$byte] = true;
            }
        }

        self::assertCount(24, $seen);
        foreach ($seen as $bytes) {
            self::assertGreaterThan(20, \count($bytes));
        }
    }

    public function testUnknownKeyWrongContextAndWrongTagLookTheSame(): void
    {
        $value = self::goldenEncrypter()->encrypt('secret', 'a');
        $otherKey = new SymmetricEncrypter(new Keyring(EncryptionKey::generate('golden-2026')));
        $messages = [];
        foreach ([
            static fn () => self::encrypter()->decrypt($value, 'a'),
            static fn () => $otherKey->decrypt($value, 'a'),
            static fn () => self::goldenEncrypter()->decrypt($value, 'b'),
            static fn () => self::goldenEncrypter()->decrypt(\substr($value, 0, -4) . 'AAAA', 'a'),
        ] as $decrypt) {
            try {
                $decrypt();
                self::fail('Expected an exception.');
            } catch (DecryptionFailed $e) {
                $messages[] = [$e->getMessage(), $e->getCode(), $e->getPrevious()];
            }
        }
        self::assertCount(1, \array_unique($messages, \SORT_REGULAR));
    }

    public function testTheContextIsRequired(): void
    {
        foreach ([[SymmetricEncrypter::class, 'encrypt'], [SymmetricEncrypter::class, 'decrypt'], [MigratingDecrypter::class, 'decrypt'], [MigratingDecrypter::class, 'reencrypt']] as [$class, $method]) {
            self::assertSame(2, (new \ReflectionMethod($class, $method))->getNumberOfRequiredParameters(), $method);
        }
        // encrypted without a context by version 0.2.1 or older
        self::assertSame('old', self::goldenEncrypter()->decrypt('psec1.C2dvbGRlbi0yMDI2SqQ0faUmypyK2J6BLDc5R1-ABueKS0u8J26VXK3rJuR_nmKHYtVdQb0jiw', ''));
    }

    public function testKeysCannotBeSerialized(): void
    {
        $this->expectException(\LogicException::class);
        \serialize(EncryptionKey::generate('a'));
    }

    public function testDuplicateKeyIdsAreRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new Keyring(EncryptionKey::generate('a'), EncryptionKey::generate('a'));
    }

    public function testRsaOaepLegacyValuesAreMigrated(): void
    {
        $legacyValue = self::rsaEncrypt('legacy secret', \OPENSSL_PKCS1_OAEP_PADDING);
        $legacyReads = 0;
        $migrating = new MigratingDecrypter(
            self::encrypter(),
            new RsaPrivateKeyDecryptor(self::rsaKey()),
            static function () use (&$legacyReads): void {
                ++$legacyReads;
            },
        );

        $decrypted = $migrating->decrypt($legacyValue, '');
        self::assertSame('legacy secret', $decrypted->plaintext);
        self::assertTrue($decrypted->legacy);
        self::assertTrue($decrypted->needsReencryption);
        self::assertStringNotContainsString('legacy secret', \print_r($decrypted, true));

        $migrated = $migrating->reencrypt($legacyValue, 'users.note:7');
        self::assertIsString($migrated);
        self::assertTrue(SymmetricEncrypter::isCurrentFormat($migrated));
        self::assertNull($migrating->reencrypt($migrated, 'users.note:7'));

        $current = $migrating->decrypt($migrated, 'users.note:7');
        self::assertSame('legacy secret', $current->plaintext);
        self::assertFalse($current->legacy);
        self::assertFalse($current->needsReencryption);
        self::assertSame(2, $legacyReads);
    }

    public function testPkcs1v15MustBeRequestedExplicitly(): void
    {
        $legacyValue = self::rsaEncrypt('old secret', \OPENSSL_PKCS1_PADDING);

        $insecure = new RsaPrivateKeyDecryptor(self::rsaKey(), padding: RsaPadding::Pkcs1v15Insecure, plaintextCheck: static fn (string $p): bool => $p === 'old secret');
        self::assertSame('old secret', $insecure->decrypt($legacyValue));

        $this->expectException(DecryptionFailed::class);
        (new RsaPrivateKeyDecryptor(self::rsaKey()))->decrypt($legacyValue);
    }

    public function testRsaDecryptorRejectsGarbageAndRawMode(): void
    {
        $raw = \base64_decode(self::rsaEncrypt('raw', \OPENSSL_PKCS1_OAEP_PADDING), true);
        self::assertIsString($raw);
        self::assertSame('raw', (new RsaPrivateKeyDecryptor(self::rsaKey(), base64: false))->decrypt($raw));

        foreach (['', 'not base64!', \base64_encode('short')] as $value) {
            try {
                (new RsaPrivateKeyDecryptor(self::rsaKey()))->decrypt($value);
                self::fail('Expected an invalid value to be rejected.');
            } catch (DecryptionFailed) {
                self::addToAssertionCount(1);
            }
        }
        self::assertFalse(\openssl_error_string());
    }

    public function testPkcs1v15NeedsAPlaintextCheck(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('plaintextCheck');
        new RsaPrivateKeyDecryptor(self::rsaKey(), padding: RsaPadding::Pkcs1v15Insecure);
    }

    public function testWrongRsaKeyOrPaddingDoesNotReplaceValues(): void
    {
        $otherKey = \openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => \OPENSSL_KEYTYPE_RSA]);
        self::assertInstanceOf(\OpenSSLAsymmetricKey::class, $otherKey);
        $check = static fn (string $plaintext): bool => \preg_match('/^secret [0-9]$/D', $plaintext) === 1;

        foreach ([[$otherKey, \OPENSSL_PKCS1_PADDING], [self::rsaKey(), \OPENSSL_PKCS1_OAEP_PADDING]] as [$key, $padding]) {
            $migrating = new MigratingDecrypter(
                self::encrypter(),
                new RsaPrivateKeyDecryptor($key, padding: RsaPadding::Pkcs1v15Insecure, plaintextCheck: $check),
            );
            for ($i = 0; $i < 10; ++$i) {
                try {
                    $migrating->reencrypt(self::rsaEncrypt('secret ' . $i, $padding), 'ctx');
                    self::fail('A value was replaced by random bytes.');
                } catch (DecryptionFailed) {
                    self::addToAssertionCount(1);
                }
            }
        }
    }

    public function testOnlyRsaPrivateKeysAreAccepted(): void
    {
        $ec = \openssl_pkey_new(['private_key_type' => \OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        self::assertInstanceOf(\OpenSSLAsymmetricKey::class, $ec);
        $details = \openssl_pkey_get_details(self::rsaKey());
        self::assertIsArray($details);
        self::assertIsString($details['key']);
        $public = \openssl_pkey_get_public($details['key']);
        self::assertInstanceOf(\OpenSSLAsymmetricKey::class, $public);

        foreach ([$ec, $public] as $key) {
            try {
                new RsaPrivateKeyDecryptor($key);
                self::fail('Expected the key to be rejected.');
            } catch (\InvalidArgumentException $e) {
                self::assertSame('The key is not an RSA private key.', $e->getMessage());
            }
        }
        self::assertFalse(\openssl_error_string());
    }

    public function testEncryptedRsaKeyWithoutAPassphraseDoesNotWaitForInput(): void
    {
        self::assertTrue(\openssl_pkey_export(self::rsaKey(), $pem, 'pass phrase'));
        self::assertIsString($pem);
        $file = \tempnam(\sys_get_temp_dir(), 'key');
        self::assertIsString($file);
        \file_put_contents($file, $pem);

        // a separate process, because it would wait forever; its input stays open
        $code = 'require $argv[1]; require $argv[2]; require $argv[3];'
            . 'try { new voku\PhpSecurity\Crypto\RsaPrivateKeyDecryptor((string) file_get_contents($argv[4])); } catch (InvalidArgumentException) { echo "rejected"; }';
        $source = \dirname(__DIR__, 2) . '/src/Crypto/';
        $process = \proc_open(
            [\PHP_BINARY, '-r', $code, $source . 'LegacyDecryptor.php', $source . 'RsaPadding.php', $source . 'RsaPrivateKeyDecryptor.php', $file],
            [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']],
            $pipes,
        );
        self::assertIsResource($process);
        $read = [$pipes[1]];
        $none = null;
        $ready = \stream_select($read, $none, $none, 10);
        $output = $ready === 1 ? \stream_get_contents($pipes[1]) : 'waits';
        \proc_terminate($process);
        \proc_close($process);
        \unlink($file);

        self::assertSame('rejected', $output);
    }

    public function testInvalidRsaKeyIsRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new RsaPrivateKeyDecryptor('-----BEGIN PRIVATE KEY-----nope');
    }

    public function testMigratingDecrypterKeepsContextForCurrentValues(): void
    {
        $migrating = new MigratingDecrypter(self::encrypter(), new RsaPrivateKeyDecryptor(self::rsaKey()));
        $value = self::encrypter()->encrypt('secret', 'a');

        $this->expectException(DecryptionFailed::class);
        $migrating->decrypt($value, 'b');
    }

    /**
     * A value stored by this version must stay readable by every later version. The value was built from the
     * documented format with fixed inputs: key 0x00..0x1f, key ID "golden-2026", nonce 0x40..0x57,
     * context "users.iban:42".
     */
    public function testFrozenGoldenValueStaysReadable(): void
    {
        $golden = 'psec1.C2dvbGRlbi0yMDI2QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXkHw9SePXSSK_xLOKn6lWoKKLnvQjaXDjZx4Tr6UjvEr3xkYkXnk';

        self::assertSame('DE89370400440532013000', self::goldenEncrypter()->decrypt($golden, 'users.iban:42'));
        self::assertSame('golden-2026', SymmetricEncrypter::keyIdOf($golden));
    }

    public function testDocumentedFormatIsWhatEncryptProduces(): void
    {
        $value = self::goldenEncrypter()->encrypt('payload', 'ctx');
        $raw = \base64_decode(\strtr(\substr($value, \strlen(SymmetricEncrypter::PREFIX)), '-_', '+/'), true);
        self::assertIsString($raw);

        $header = "\x0Bgolden-2026";
        self::assertStringStartsWith($header, $raw);
        $nonce = \substr($raw, \strlen($header), 24);
        $ciphertext = \substr($raw, \strlen($header) + 24);
        self::assertSame(\strlen('payload') + 16, \strlen($ciphertext));

        $additionalData = SymmetricEncrypter::PREFIX . $header . \pack('N', 3) . 'ctx';
        self::assertSame(
            'payload',
            \sodium_crypto_aead_xchacha20poly1305_ietf_decrypt($ciphertext, $additionalData, $nonce, self::goldenKey()->bytes()),
        );
        self::assertSame(6 + (int) \ceil((41 + 11 + 7) * 4 / 3), \strlen($value));
    }

    public function testEveryTruncationIsRejected(): void
    {
        $encrypter = self::encrypter();
        $value = $encrypter->encrypt('secret', 'ctx');

        for ($length = 0; $length < \strlen($value); ++$length) {
            try {
                $encrypter->decrypt(\substr($value, 0, $length), 'ctx');
                self::fail(\sprintf('Truncation to %d characters was accepted.', $length));
            } catch (DecryptionFailed) {
                self::addToAssertionCount(1);
            }
        }
    }

    public function testEveryCharacterChangeIsRejected(): void
    {
        $encrypter = self::encrypter();
        $value = $encrypter->encrypt('secret', 'ctx');

        for ($i = \strlen(SymmetricEncrypter::PREFIX); $i < \strlen($value); ++$i) {
            foreach (['A', 'f', '_'] as $replacement) {
                if ($value[$i] === $replacement) {
                    continue;
                }
                $modified = $value;
                $modified[$i] = $replacement;
                try {
                    $encrypter->decrypt($modified, 'ctx');
                    self::fail(\sprintf('A change at position %d was accepted.', $i));
                } catch (DecryptionFailed) {
                    self::addToAssertionCount(1);
                }
            }
        }
    }

    public function testNonCanonicalEncodingIsRejected(): void
    {
        $encrypter = self::encrypter();
        // 23-byte plaintext + 6-byte key ID: 70 raw bytes, so the last Base64 character carries 4 unused bits
        $value = $encrypter->encrypt(\str_repeat('x', 23), 'ctx');
        $last = \strpos('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_', $value[\strlen($value) - 1]);
        self::assertIsInt($last);
        self::assertSame(0, $last & 0b1111);

        $nonCanonical = \substr($value, 0, -1) . 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'[$last | 1];

        self::assertNull(SymmetricEncrypter::keyIdOf($nonCanonical));
        $this->expectException(DecryptionFailed::class);
        $encrypter->decrypt($nonCanonical, 'ctx');
    }

    public function testContextFramingIsUnambiguous(): void
    {
        $encrypter = self::encrypter();

        foreach ([['a', "a\0"], ['', "\0"], ['users.iban:4', 'users.iban:42'], ['ctx', 'CTX']] as [$context, $other]) {
            $value = $encrypter->encrypt('secret', $context);
            try {
                $encrypter->decrypt($value, $other);
                self::fail('A different context was accepted.');
            } catch (DecryptionFailed) {
                self::addToAssertionCount(1);
            }
        }
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function plaintexts(): iterable
    {
        yield 'NUL bytes' => ["\0\0\0"];
        yield 'binary' => [\implode('', \array_map(\chr(...), \range(0, 255)))];
        yield 'multibyte' => ['Grüße 🔐 Ωμέγα'];
        yield 'invalid UTF-8' => ["\xC3\x28\xFF"];
        yield 'one MiB' => [\str_repeat('a', 1024 * 1024)];
        yield 'looks like a value' => ['psec1.AAAA'];
    }

    #[DataProvider('plaintexts')]
    public function testArbitraryPlaintextsRoundTrip(string $plaintext): void
    {
        $encrypter = self::encrypter();

        self::assertSame($plaintext, $encrypter->decrypt($encrypter->encrypt($plaintext, 'ctx'), 'ctx'));
    }

    public function testKeyIdLengthBoundaries(): void
    {
        foreach (['a', \str_repeat('k', 64)] as $id) {
            $encrypter = new SymmetricEncrypter(new Keyring(EncryptionKey::generate($id)));
            $value = $encrypter->encrypt('secret', '');
            self::assertSame($id, SymmetricEncrypter::keyIdOf($value));
            self::assertSame('secret', $encrypter->decrypt($value, ''));
        }
    }

    public function testBrokenCurrentValueNeverFallsBackToLegacy(): void
    {
        $legacy = new class implements LegacyDecryptor {
            public int $calls = 0;

            public function decrypt(string $storedValue): string
            {
                ++$this->calls;

                return 'from legacy';
            }
        };
        $migrating = new MigratingDecrypter(self::encrypter(), $legacy);
        $value = self::encrypter()->encrypt('secret', '');

        foreach ([\substr($value, 0, -1), $value . 'A', 'psec1.', 'psec1.!!!'] as $broken) {
            try {
                $migrating->decrypt($broken, '');
                self::fail('A broken current-format value was accepted.');
            } catch (DecryptionFailed) {
                self::addToAssertionCount(1);
            }
        }
        self::assertSame(0, $legacy->calls);
    }

    public function testFailedLegacyReadIsNotCounted(): void
    {
        $legacyReads = 0;
        $migrating = new MigratingDecrypter(
            self::encrypter(),
            new RsaPrivateKeyDecryptor(self::rsaKey()),
            static function () use (&$legacyReads): void {
                ++$legacyReads;
            },
        );

        foreach (['', 'garbage', \base64_encode(\random_bytes(256))] as $value) {
            try {
                $migrating->decrypt($value, '');
                self::fail('An invalid legacy value was accepted.');
            } catch (DecryptionFailed) {
                self::addToAssertionCount(1);
            }
        }
        self::assertSame(0, $legacyReads);
    }

    /**
     * With PKCS#1 v1.5, OpenSSL may return random bytes instead of an error for a corrupted value. Without a
     * plaintext check, the migration would store those bytes as a genuine, authenticated value.
     */
    public function testPlaintextCheckStopsMigratingGarbage(): void
    {
        $corrupted = \base64_encode(\random_bytes(256));
        $isIban = static fn (string $plaintext): bool => \preg_match('/^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$/D', $plaintext) === 1;
        $migrating = new MigratingDecrypter(
            self::encrypter(),
            new RsaPrivateKeyDecryptor(self::rsaKey(), padding: RsaPadding::Pkcs1v15Insecure, plaintextCheck: $isIban),
        );

        self::assertSame('DE89370400440532013000', $migrating->decrypt(self::rsaEncrypt('DE89370400440532013000', \OPENSSL_PKCS1_PADDING), '')->plaintext);

        $this->expectException(DecryptionFailed::class);
        $migrating->reencrypt($corrupted, '');
    }

    public function testBatchMigrationIsIdempotentAndKeepsContext(): void
    {
        $old = EncryptionKey::generate('2025');
        $new = EncryptionKey::generate('2026');
        $oldEncrypter = new SymmetricEncrypter(new Keyring($old));
        $encrypter = new SymmetricEncrypter(new Keyring($new, $old));
        $migrating = new MigratingDecrypter($encrypter, new RsaPrivateKeyDecryptor(self::rsaKey()));

        $rows = [
            1 => self::rsaEncrypt('legacy', \OPENSSL_PKCS1_OAEP_PADDING),
            2 => $oldEncrypter->encrypt('old key', 'users.note:2'),
            3 => $encrypter->encrypt('current', 'users.note:3'),
        ];
        $expected = [1 => 'legacy', 2 => 'old key', 3 => 'current'];

        foreach ([1, 2] as $run) {
            $changed = 0;
            foreach ($rows as $id => $stored) {
                $migrated = $migrating->reencrypt($stored, "users.note:{$id}");
                if ($migrated !== null) {
                    $rows[$id] = $migrated;
                    ++$changed;
                }
            }
            self::assertSame($run === 1 ? 2 : 0, $changed);
        }

        foreach ($rows as $id => $stored) {
            self::assertSame('2026', SymmetricEncrypter::keyIdOf($stored));
            self::assertSame($expected[$id], $encrypter->decrypt($stored, "users.note:{$id}"));
            self::assertFalse($encrypter->needsReencryption($stored));
        }

        $this->expectException(DecryptionFailed::class);
        $encrypter->decrypt($rows[1], 'users.note:2');
    }

    public function testRsaPrivateKeyFromPemWithPassphrase(): void
    {
        self::assertTrue(\openssl_pkey_export(self::rsaKey(), $pem, 'pass phrase'));
        self::assertIsString($pem);

        $decryptor = new RsaPrivateKeyDecryptor($pem, 'pass phrase');
        self::assertSame('pem', $decryptor->decrypt(self::rsaEncrypt('pem', \OPENSSL_PKCS1_OAEP_PADDING)));
        self::assertStringNotContainsString('BEGIN', \print_r($decryptor, true));

        $this->expectException(\InvalidArgumentException::class);
        new RsaPrivateKeyDecryptor($pem, 'wrong');
    }

    private static function goldenKey(): EncryptionKey
    {
        return new EncryptionKey('golden-2026', \implode('', \array_map(\chr(...), \range(0, 31))));
    }

    private static function goldenEncrypter(): SymmetricEncrypter
    {
        return new SymmetricEncrypter(new Keyring(self::goldenKey()));
    }

    private static function encrypter(): SymmetricEncrypter
    {
        self::$key ??= EncryptionKey::generate('2026-a');

        return new SymmetricEncrypter(new Keyring(self::$key));
    }

    private static function rsaKey(): \OpenSSLAsymmetricKey
    {
        if (self::$rsaKey === null) {
            $key = \openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => \OPENSSL_KEYTYPE_RSA]);
            self::assertInstanceOf(\OpenSSLAsymmetricKey::class, $key);
            self::$rsaKey = $key;
        }

        return self::$rsaKey;
    }

    private static function rsaEncrypt(string $plaintext, int $padding): string
    {
        $details = \openssl_pkey_get_details(self::rsaKey());
        self::assertIsArray($details);
        self::assertIsString($details['key']);
        self::assertTrue(\openssl_public_encrypt($plaintext, $ciphertext, $details['key'], $padding));
        self::assertIsString($ciphertext);

        return \base64_encode($ciphertext);
    }
}
