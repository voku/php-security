<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Crypto;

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
}
