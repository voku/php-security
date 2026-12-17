<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Crypto;

enum RsaPadding
{
    /** `OPENSSL_PKCS1_OAEP_PADDING` */
    case Oaep;

    /**
     * `OPENSSL_PKCS1_PADDING`, the default of `openssl_public_encrypt()`. Vulnerable to padding-oracle attacks
     * (Bleichenbacher). Use only to read existing data during a migration.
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
