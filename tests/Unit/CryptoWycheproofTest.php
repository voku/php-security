<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use voku\PhpSecurity\Crypto\DecryptionFailed;
use voku\PhpSecurity\Crypto\RsaPadding;
use voku\PhpSecurity\Crypto\RsaPrivateKeyDecryptor;

/**
 * Project Wycheproof vectors (https://github.com/C2SP/wycheproof, Apache-2.0, see tests/Fixtures/wycheproof).
 * They check the primitives under SymmetricEncrypter and the behaviour of RsaPrivateKeyDecryptor on valid, invalid and
 * edge-case ciphertexts.
 */
final class CryptoWycheproofTest extends TestCase
{
    /**
     * @return iterable<string, array{string, string, string, string, string, string, string}>
     */
    public static function xchachaVectors(): iterable
    {
        foreach (self::vectors('xchacha20_poly1305_test.json') as [$group, $test]) {
            yield 'tcId ' . self::string($test, 'tcId') => [
                self::hex($test, 'key'),
                self::hex($test, 'iv'),
                self::hex($test, 'aad'),
                self::hex($test, 'msg'),
                self::hex($test, 'ct') . self::hex($test, 'tag'),
                self::string($test, 'result'),
                self::string($test, 'comment'),
            ];
        }
    }

    #[DataProvider('xchachaVectors')]
    public function testXChaCha20Poly1305(
        string $key,
        string $nonce,
        string $aad,
        string $msg,
        string $ciphertextWithTag,
        string $result,
        string $comment,
    ): void {
        $decrypted = \sodium_crypto_aead_xchacha20poly1305_ietf_decrypt($ciphertextWithTag, $aad, $nonce, $key);

        if ($result === 'invalid') {
            self::assertFalse($decrypted, $comment);

            return;
        }

        self::assertSame($msg, $decrypted, $comment);
        self::assertSame(
            \bin2hex($ciphertextWithTag),
            \bin2hex(\sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($msg, $aad, $nonce, $key)),
            $comment,
        );
    }

    /**
     * @return iterable<string, array{string, string, string, string, string, string}>
     */
    public static function rsaOaepVectors(): iterable
    {
        foreach (self::vectors('rsa_oaep_2048_sha1_mgf1sha1_test.json') as [$group, $test]) {
            yield 'tcId ' . self::string($test, 'tcId') => [
                self::string($group, 'privateKeyPem'),
                self::hex($test, 'ct'),
                self::hex($test, 'msg'),
                self::hex($test, 'label'),
                self::string($test, 'result'),
                self::string($test, 'comment'),
            ];
        }
    }

    /**
     * `openssl_private_decrypt()` cannot pass an OAEP label, so labelled ciphertexts must be rejected as well.
     */
    #[DataProvider('rsaOaepVectors')]
    public function testRsaOaep(string $pem, string $ct, string $msg, string $label, string $result, string $comment): void
    {
        $decryptor = new RsaPrivateKeyDecryptor($pem, base64: false);

        if ($result === 'valid' && $label === '') {
            self::assertSame(\bin2hex($msg), \bin2hex($decryptor->decrypt($ct)), $comment);
            self::assertFalse(\openssl_error_string());

            return;
        }

        try {
            $decryptor->decrypt($ct);
            self::fail('Expected rejection: ' . $comment);
        } catch (DecryptionFailed $e) {
            self::assertSame('The value cannot be decrypted.', $e->getMessage());
        }
        self::assertFalse(\openssl_error_string());
    }

    /**
     * @return iterable<string, array{string, string, string, string, string}>
     */
    public static function rsaPkcs1Vectors(): iterable
    {
        foreach (self::vectors('rsa_pkcs1_2048_test.json') as [$group, $test]) {
            yield 'tcId ' . self::string($test, 'tcId') => [
                self::string($group, 'privateKeyPem'),
                self::hex($test, 'ct'),
                self::hex($test, 'msg'),
                self::string($test, 'result'),
                self::string($test, 'comment'),
            ];
        }
    }

    /**
     * Invalid PKCS#1 v1.5 padding either fails or, with implicit rejection, yields a plaintext that is not the
     * original. Either way, the result must never be the message, and a plaintext check must be able to reject it.
     */
    #[DataProvider('rsaPkcs1Vectors')]
    public function testRsaPkcs1v15(string $pem, string $ct, string $msg, string $result, string $comment): void
    {
        $decryptor = new RsaPrivateKeyDecryptor($pem, padding: RsaPadding::Pkcs1v15Insecure, base64: false, plaintextCheck: static fn (): bool => true);

        if ($result === 'valid') {
            self::assertSame(\bin2hex($msg), \bin2hex($decryptor->decrypt($ct)), $comment);

            return;
        }

        try {
            $plaintext = $decryptor->decrypt($ct);
            self::assertNotSame(\bin2hex($msg), \bin2hex($plaintext), $comment);
        } catch (DecryptionFailed) {
            self::addToAssertionCount(1);
        }
        self::assertFalse(\openssl_error_string());

        $checked = new RsaPrivateKeyDecryptor(
            $pem,
            padding: RsaPadding::Pkcs1v15Insecure,
            base64: false,
            plaintextCheck: static fn (string $plaintext): bool => $plaintext === $msg,
        );
        $this->expectException(DecryptionFailed::class);
        $checked->decrypt($ct);
    }

    /**
     * @return iterable<array{array<array-key, mixed>, array<array-key, mixed>}> group and test
     */
    private static function vectors(string $file): iterable
    {
        $json = \file_get_contents(__DIR__ . '/../Fixtures/wycheproof/' . $file);
        self::assertIsString($json);
        $data = \json_decode($json, true, 512, \JSON_THROW_ON_ERROR);
        self::assertIsArray($data);
        self::assertIsArray($data['testGroups']);

        foreach ($data['testGroups'] as $group) {
            self::assertIsArray($group);
            self::assertIsArray($group['tests']);
            foreach ($group['tests'] as $test) {
                self::assertIsArray($test);
                yield [$group, $test];
            }
        }
    }

    /**
     * @param array<array-key, mixed> $data
     */
    private static function string(array $data, string $key): string
    {
        $value = $data[$key] ?? null;
        self::assertTrue(\is_string($value) || \is_int($value));

        return (string) $value;
    }

    /**
     * @param array<array-key, mixed> $data
     */
    private static function hex(array $data, string $key): string
    {
        $value = \hex2bin(self::string($data, $key));
        self::assertIsString($value);

        return $value;
    }
}
