<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Crypto;

/**
 * Reads the current format and a legacy format side by side while existing values are migrated.
 *
 * New values are always written by {@see SymmetricEncrypter}. Read through this class, re-encrypt what
 * {@see Decrypted::$needsReencryption} reports, and remove the legacy decryptor once no legacy value is left.
 *
 * Keep the transition short: values in a legacy format carry no context and, for RSA, anyone holding the public key
 * can create one that this class accepts. Whoever can write the column can also copy a legacy value of someone else into
 * their own row, and the application decrypts it for them.
 */
final readonly class MigratingDecrypter
{
    /** @var (\Closure(): void)|null */
    private ?\Closure $onLegacyRead;

    /**
     * @param (callable(): void)|null $onLegacyRead called for each legacy read, e.g. to count remaining reads; receives
     *                                              no value or plaintext
     */
    public function __construct(
        private SymmetricEncrypter $encrypter,
        private LegacyDecryptor $legacy,
        ?callable $onLegacyRead = null,
    ) {
        $this->onLegacyRead = $onLegacyRead === null ? null : $onLegacyRead(...);
    }

    /**
     * @param string $context used only for values in the current format; legacy values have none
     *
     * @throws DecryptionFailed
     */
    public function decrypt(string $storedValue, string $context): Decrypted
    {
        if (SymmetricEncrypter::isCurrentFormat($storedValue)) {
            return new Decrypted(
                $this->encrypter->decrypt($storedValue, $context),
                false,
                $this->encrypter->needsReencryption($storedValue),
            );
        }

        $plaintext = $this->legacy->decrypt($storedValue);
        if ($this->onLegacyRead !== null) {
            ($this->onLegacyRead)();
        }

        return new Decrypted($plaintext, true, true);
    }

    /**
     * Returns the value in the current format with the active key, or null if it is already up to date.
     *
     * @throws DecryptionFailed
     */
    public function reencrypt(string $storedValue, string $context): ?string
    {
        $decrypted = $this->decrypt($storedValue, $context);
        if (!$decrypted->needsReencryption) {
            return null;
        }

        return $this->encrypter->encrypt($decrypted->plaintext, $context);
    }
}
