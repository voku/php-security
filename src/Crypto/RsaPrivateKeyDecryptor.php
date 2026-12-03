<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Crypto;

/**
 * Reads values written with `openssl_public_encrypt()`, for migration only. It never encrypts.
 */
final readonly class RsaPrivateKeyDecryptor implements LegacyDecryptor
{
    private \OpenSSLAsymmetricKey $privateKey;

    /**
     * @param \OpenSSLAsymmetricKey|string $privateKey a key resource, PEM string or "file://..." path
     * @param bool                         $base64     whether stored values are Base64-encoded raw ciphertexts
     */
    public function __construct(
        #[\SensitiveParameter] \OpenSSLAsymmetricKey|string $privateKey,
        #[\SensitiveParameter] ?string $passphrase = null,
        private RsaPadding $padding = RsaPadding::Oaep,
        private bool $base64 = true,
    ) {
        if (!\function_exists('openssl_private_decrypt')) {
            throw new \LogicException('RsaPrivateKeyDecryptor requires ext-openssl.');
        }

        $key = $privateKey instanceof \OpenSSLAsymmetricKey
            ? $privateKey
            : \openssl_pkey_get_private($privateKey, $passphrase);
        self::clearOpenSslErrors();
        if ($key === false) {
            throw new \InvalidArgumentException('The RSA private key cannot be loaded.');
        }

        $this->privateKey = $key;
    }

    public function decrypt(string $storedValue): string
    {
        $ciphertext = $this->base64 ? \base64_decode(\trim($storedValue), true) : $storedValue;
        if ($ciphertext === false || $ciphertext === '') {
            throw new DecryptionFailed('The value cannot be decrypted.');
        }

        $ok = \openssl_private_decrypt($ciphertext, $plaintext, $this->privateKey, $this->padding->opensslConstant());
        self::clearOpenSslErrors();
        if (!$ok || !\is_string($plaintext)) {
            throw new DecryptionFailed('The value cannot be decrypted.');
        }

        return $plaintext;
    }

    /**
     * @return array{padding: string, base64: bool}
     */
    public function __debugInfo(): array
    {
        return ['padding' => $this->padding->name, 'base64' => $this->base64];
    }

    private static function clearOpenSslErrors(): void
    {
        while (\openssl_error_string() !== false) {
            // drain the queue so errors do not leak into unrelated code
        }
    }
}
