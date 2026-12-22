<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Crypto;

/**
 * Reads values written with `openssl_public_encrypt()`, for migration only. It never encrypts.
 *
 * With PKCS#1 v1.5 padding, current OpenSSL versions do not report invalid padding: they return a random-looking
 * plaintext instead ("implicit rejection", a defence against Bleichenbacher's attack). A corrupted or forged value then
 * "decrypts" successfully, and with the wrong key or padding almost every value does. So this padding needs a `$plaintextCheck`
 * that recognises your real data (format, length, charset): such values are rejected instead of being migrated as garbage.
 *
 * OpenSSL builds without implicit rejection show whether the padding is valid, which lets an attacker who can try many
 * values decrypt others. Pass only stored values, never one from a request, and migrate them in a batch soon.
 *
 * Every call empties the OpenSSL error queue, also of errors from earlier calls of other code.
 */
final readonly class RsaPrivateKeyDecryptor implements LegacyDecryptor
{
    private \OpenSSLAsymmetricKey $privateKey;

    /** @var (\Closure(string): bool)|null */
    private ?\Closure $plaintextCheck;

    /**
     * @param \OpenSSLAsymmetricKey|string $privateKey a key resource, PEM string or "file://..." path
     * @param bool                         $base64     whether stored values are Base64-encoded raw ciphertexts
     * @param (callable(string): bool)|null $plaintextCheck returns false for a plaintext that cannot be genuine; required for
     *                                                     PKCS#1 v1.5. Mark its parameter #[\SensitiveParameter]
     */
    public function __construct(
        #[\SensitiveParameter] \OpenSSLAsymmetricKey|string $privateKey,
        #[\SensitiveParameter] ?string $passphrase = null,
        private RsaPadding $padding = RsaPadding::Oaep,
        private bool $base64 = true,
        ?callable $plaintextCheck = null,
    ) {
        if ($padding === RsaPadding::Pkcs1v15Insecure && $plaintextCheck === null) {
            throw new \InvalidArgumentException('PKCS#1 v1.5 padding needs a plaintextCheck: OpenSSL returns random bytes for a wrong key or an invalid value.');
        }
        $this->plaintextCheck = $plaintextCheck === null ? null : $plaintextCheck(...);

        if (!\function_exists('openssl_private_decrypt')) {
            throw new \LogicException('RsaPrivateKeyDecryptor requires ext-openssl.');
        }

        $key = $privateKey instanceof \OpenSSLAsymmetricKey
            ? $privateKey
            // with null, OpenSSL asks for the passphrase of an encrypted key on the terminal and waits
            : \openssl_pkey_get_private($privateKey, $passphrase ?? '');
        $details = $key === false ? false : \openssl_pkey_get_details($key);
        self::clearOpenSslErrors();
        if ($key === false || $details === false) {
            throw new \InvalidArgumentException('The RSA private key cannot be loaded.');
        }
        if ($details['type'] !== \OPENSSL_KEYTYPE_RSA || !\is_array($details['rsa'] ?? null) || !isset($details['rsa']['d'])) {
            throw new \InvalidArgumentException('The key is not an RSA private key.');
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
        if ($this->plaintextCheck !== null && !($this->plaintextCheck)($plaintext)) {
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
