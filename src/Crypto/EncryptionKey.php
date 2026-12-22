<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Crypto;

/**
 * A 256-bit key for {@see SymmetricEncrypter}, identified by an ID that is stored with every value it encrypts.
 *
 * Keep keys in a secret store or environment, not in the database next to the data. Never reuse a key ID for a
 * different key. The bytes must be random: use {@see generate()}, never a passphrase or a hash of one.
 */
final readonly class EncryptionKey
{
    public const int LENGTH = 32;

    private const string ID_PATTERN = '/^[A-Za-z0-9._-]{1,64}$/D';

    public string $id;

    /** Hides the bytes from var_export(), array casts and dump(), which do not use __debugInfo(). */
    private \SensitiveParameterValue $bytes;

    public function __construct(string $id, #[\SensitiveParameter] string $bytes)
    {
        if (\preg_match(self::ID_PATTERN, $id) !== 1) {
            throw new \InvalidArgumentException('The key ID must be 1 to 64 characters of A-Z, a-z, 0-9, ".", "_" or "-".');
        }
        if (\strlen($bytes) !== self::LENGTH) {
            throw new \InvalidArgumentException(\sprintf('The key must be exactly %d bytes long.', self::LENGTH));
        }

        $this->id = $id;
        $this->bytes = new \SensitiveParameterValue($bytes);
    }

    public static function generate(string $id): self
    {
        return new self($id, \random_bytes(self::LENGTH));
    }

    /**
     * Accepts standard or URL-safe Base64, with or without padding, e.g. from an environment variable.
     */
    public static function fromBase64(string $id, #[\SensitiveParameter] string $encoded): self
    {
        $decoded = \base64_decode(\strtr(\trim($encoded), '-_', '+/'), true);
        if ($decoded === false) {
            throw new \InvalidArgumentException('The key is not valid Base64.');
        }

        return new self($id, $decoded);
    }

    /**
     * Use only to export a newly generated key into a secret store.
     */
    public function toBase64(): string
    {
        return \base64_encode($this->bytes());
    }

    /**
     * @internal
     */
    public function bytes(): string
    {
        $bytes = $this->bytes->getValue();
        if (!\is_string($bytes)) {
            throw new \LogicException('The key is not a string.');
        }

        return $bytes;
    }

    /**
     * @return array{id: string, bytes: string}
     */
    public function __debugInfo(): array
    {
        return ['id' => $this->id, 'bytes' => '[redacted]'];
    }

    /**
     * @return never
     */
    public function __serialize(): array
    {
        throw new \LogicException('Encryption keys cannot be serialized.');
    }
}
