<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Crypto;

/**
 * Authenticated symmetric encryption (XChaCha20-Poly1305 from ext-sodium) with a versioned, key-identified format.
 *
 * Use it where the same application encrypts and decrypts, which is where `openssl_public_encrypt()` is often used
 * without needing a public key. Symmetric encryption with 256-bit keys is not what quantum attacks on RSA and elliptic
 * curves break, so this replaces such call sites without new or experimental cryptography.
 *
 * It does not replace public-key encryption between different parties.
 *
 * Format: `psec1.` followed by unpadded Base64url of
 * `key-id length (1 byte) | key id | nonce (24 bytes) | ciphertext with tag`.
 * The prefix, the key ID and the context are authenticated as additional data.
 */
final readonly class SymmetricEncrypter
{
    public const string PREFIX = 'psec1.';

    private const int NONCE_LENGTH = 24;

    private const int TAG_LENGTH = 16;

    public function __construct(private Keyring $keyring)
    {
        if (!\function_exists('sodium_crypto_aead_xchacha20poly1305_ietf_encrypt')) {
            throw new \LogicException('SymmetricEncrypter requires ext-sodium.');
        }
    }

    /**
     * @param string $context binds the value to where it is stored, e.g. "users.iban:42"; the same context is required
     *                        to decrypt, so a value copied to another row or column is rejected; '' = no protection
     *                        against this. An older value of the same row is always accepted
     */
    public function encrypt(#[\SensitiveParameter] string $plaintext, string $context): string
    {
        $key = $this->keyring->active();
        $idLength = \strlen($key->id);
        if ($idLength < 1 || $idLength > 255) {
            // EncryptionKey already limits IDs to 64 characters; the format stores the length in one byte
            throw new \LogicException('The key ID length does not fit the format.');
        }
        $nonce = \random_bytes(self::NONCE_LENGTH);
        $header = \chr($idLength) . $key->id;

        $ciphertext = \sodium_crypto_aead_xchacha20poly1305_ietf_encrypt(
            $plaintext,
            self::additionalData($header, $context),
            $nonce,
            $key->bytes(),
        );

        return self::PREFIX . self::base64UrlEncode($header . $nonce . $ciphertext);
    }

    /**
     * @throws DecryptionFailed
     */
    public function decrypt(string $value, string $context): string
    {
        [$header, $keyId, $nonce, $ciphertext] = self::parse($value);

        $key = $this->keyring->get($keyId);
        if ($key === null) {
            throw new DecryptionFailed('The value cannot be decrypted.');
        }

        $plaintext = \sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(
            $ciphertext,
            self::additionalData($header, $context),
            $nonce,
            $key->bytes(),
        );
        if (!\is_string($plaintext)) {
            throw new DecryptionFailed('The value cannot be decrypted.');
        }

        return $plaintext;
    }

    /**
     * Whether the value looks like this format. It does not check authenticity.
     */
    public static function isCurrentFormat(string $value): bool
    {
        return \str_starts_with($value, self::PREFIX);
    }

    /**
     * Returns the key ID of a value in this format, or null. It does not check authenticity.
     */
    public static function keyIdOf(string $value): ?string
    {
        try {
            return self::parse($value)[1];
        } catch (DecryptionFailed) {
            return null;
        }
    }

    /**
     * True when the value is in this format but was not encrypted with the active key.
     */
    public function needsReencryption(string $value): bool
    {
        $keyId = self::keyIdOf($value);

        return $keyId !== null && $keyId !== $this->keyring->active()->id;
    }

    /**
     * @return array{string, string, string, string} header, key ID, nonce, ciphertext
     *
     * @throws DecryptionFailed
     */
    private static function parse(string $value): array
    {
        if (!self::isCurrentFormat($value)) {
            throw new DecryptionFailed('The value is not in a supported format.');
        }

        $raw = self::base64UrlDecode(\substr($value, \strlen(self::PREFIX)));
        if ($raw === null || $raw === '') {
            throw new DecryptionFailed('The value is not in a supported format.');
        }

        $idLength = \ord($raw[0]);
        if ($idLength < 1 || \strlen($raw) < 1 + $idLength + self::NONCE_LENGTH + self::TAG_LENGTH) {
            throw new DecryptionFailed('The value is not in a supported format.');
        }

        return [
            \substr($raw, 0, 1 + $idLength),
            \substr($raw, 1, $idLength),
            \substr($raw, 1 + $idLength, self::NONCE_LENGTH),
            \substr($raw, 1 + $idLength + self::NONCE_LENGTH),
        ];
    }

    private static function additionalData(string $header, string $context): string
    {
        return self::PREFIX . $header . \pack('N', \strlen($context)) . $context;
    }

    private static function base64UrlEncode(string $raw): string
    {
        return \rtrim(\strtr(\base64_encode($raw), '+/', '-_'), '=');
    }

    private static function base64UrlDecode(string $encoded): ?string
    {
        if (\preg_match('/^[A-Za-z0-9_-]*$/D', $encoded) !== 1 || \strlen($encoded) % 4 === 1) {
            return null;
        }

        $decoded = \base64_decode(\strtr($encoded, '-_', '+/'), true);

        // reject non-canonical encodings, so every value has exactly one stored form
        return $decoded === false || self::base64UrlEncode($decoded) !== $encoded ? null : $decoded;
    }
}
