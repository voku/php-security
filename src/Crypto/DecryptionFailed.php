<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Crypto;

/**
 * Thrown for every decryption failure. The message never contains key material, plaintext or the stored value, and it
 * does not distinguish a wrong key from a modified value.
 */
final class DecryptionFailed extends \RuntimeException
{
}
