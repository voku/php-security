<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Crypto;

enum RsaPadding
{
    /** `OPENSSL_PKCS1_OAEP_PADDING`: OAEP with SHA-1 and MGF1-SHA-1, what `openssl_public_encrypt()` writes by default. */
    case Oaep;

    /**
     * `OPENSSL_PKCS1_PADDING`, the default of `openssl_public_encrypt()`. Vulnerable to padding-oracle attacks
     * (Bleichenbacher). Use only to read existing data during a migration, not for values from a request.
     */
    case Pkcs1v15Insecure;

    public function opensslConstant(): int
    {
        return match ($this) {
            self::Oaep => \OPENSSL_PKCS1_OAEP_PADDING,
            self::Pkcs1v15Insecure => \OPENSSL_PKCS1_PADDING,
        };
    }
}
