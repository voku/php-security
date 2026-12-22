<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Crypto;

/**
 * print_r() and var_dump() do not show the plaintext, but it is a public property: do not pass this object to
 * var_export(), json_encode() or a debug dumper.
 */
final readonly class Decrypted
{
    public function __construct(
        #[\SensitiveParameter] public string $plaintext,
        /** Read through the legacy decryptor. */
        public bool $legacy,
        /** Legacy, or encrypted with a key that is no longer active. */
        public bool $needsReencryption,
    ) {
    }

    /**
     * @return array{plaintext: string, legacy: bool, needsReencryption: bool}
     */
    public function __debugInfo(): array
    {
        return ['plaintext' => '[redacted]', 'legacy' => $this->legacy, 'needsReencryption' => $this->needsReencryption];
    }

    /**
     * Keeps the plaintext out of caches, sessions and queues.
     *
     * @return never
     */
    public function __serialize(): array
    {
        throw new \LogicException('Decrypted values cannot be serialized.');
    }
}
