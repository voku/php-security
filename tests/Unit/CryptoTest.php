<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use voku\PhpSecurity\Crypto\DecryptionFailed;
use voku\PhpSecurity\Crypto\EncryptionKey;
use voku\PhpSecurity\Crypto\Keyring;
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
        self::assertSame('', $encrypter->decrypt($encrypter->encrypt(''), ''));
        self::assertSame('2026-a', SymmetricEncrypter::keyIdOf($value));
    }

    public function testSamePlaintextEncryptsDifferently(): void
    {
        $encrypter = self::encrypter();

        self::assertNotSame($encrypter->encrypt('secret'), $encrypter->encrypt('secret'));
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
        $value = $encrypter->encrypt('secret');
        $last = $value[\strlen($value) - 2];
        $value[\strlen($value) - 2] = $last === 'A' ? 'B' : 'A';

        $this->expectException(DecryptionFailed::class);
        $encrypter->decrypt($value);
    }

    public function testSwappedKeyIdIsRejected(): void
    {
        $a = EncryptionKey::generate('a');
        $b = EncryptionKey::generate('b');
        $value = (new SymmetricEncrypter(new Keyring($a, $b)))->encrypt('secret');

        $raw = \base64_decode(\strtr(\substr($value, 6), '-_', '+/'), true);
        self::assertIsString($raw);
        $raw[1] = 'b';
        $forged = SymmetricEncrypter::PREFIX . \rtrim(\strtr(\base64_encode($raw), '+/', '-_'), '=');

        $this->expectException(DecryptionFailed::class);
        (new SymmetricEncrypter(new Keyring($a, $b)))->decrypt($forged);
    }

    public function testUnknownKeyIsRejected(): void
    {
        $value = self::encrypter()->encrypt('secret');

        $this->expectException(DecryptionFailed::class);
        (new SymmetricEncrypter(new Keyring(EncryptionKey::generate('2026-a'))))->decrypt($value);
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
        self::encrypter()->decrypt($value);
    }

    public function testKeyRotation(): void
    {
        $old = EncryptionKey::generate('2025');
        $new = EncryptionKey::generate('2026');
        $oldValue = (new SymmetricEncrypter(new Keyring($old)))->encrypt('secret');

        $rotated = new SymmetricEncrypter(new Keyring($new, $old));

        self::assertSame('secret', $rotated->decrypt($oldValue));
        self::assertTrue($rotated->needsReencryption($oldValue));
        self::assertFalse($rotated->needsReencryption($rotated->encrypt('secret')));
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

        $decrypted = $migrating->decrypt($legacyValue);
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

        $insecure = new RsaPrivateKeyDecryptor(self::rsaKey(), padding: RsaPadding::Pkcs1v15Insecure);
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
