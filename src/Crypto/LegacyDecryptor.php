<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Crypto;

/**
 * Reads values written by an old encryption scheme, so {@see MigratingDecrypter} can move them to the current format.
 * Implement it for schemes this package does not cover, such as `openssl_seal()` envelopes.
 *
 * Do not implement it for unencrypted values by returning the stored value: then everything without the prefix of the
 * current format is accepted as genuine. Encrypt such values once in a batch instead.
 */
interface LegacyDecryptor
{
    /**
     * @throws DecryptionFailed
     */
    public function decrypt(string $storedValue): string;
}
