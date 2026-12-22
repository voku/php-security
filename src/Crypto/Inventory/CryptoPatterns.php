<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Crypto\Inventory;

/**
 * First-pass patterns for PHP projects. A match is a place to read, never a finding. Patterns are matched per line, so a
 * function name at the end of a line counts as a call: its parenthesis can follow on the next line. So does one before a
 * comment, a quote (callable string) or "as" (alias). PHP ignores the case of function names; without
 * a parenthesis, names in capitals are constants.
 *
 * Adapted for PHP from the pattern list of Factory AI's migrate-post-quantum skill (MIT, see NOTICE.md).
 */
final class CryptoPatterns
{
    /**
     * @var list<array{id: string, family: string, hint: string, regex: string}>
     */
    public const array PATTERNS = [
        [
            'id' => 'rsa',
            'family' => 'RSA',
            'hint' => 'RSA encryption or signature: find what it protects and who reads it',
            'regex' => '/(?<![A-Za-z0-9])(?:RSA|Rsa|rsa)(?![a-z])|(?<![A-Za-z0-9])[RP]S(?:256|384|512)(?![A-Za-z0-9])|PKCS1|OAEP|(?i:openssl_(?:(?:public|private)_(?:en|de)crypt|(?:seal|open)(?![a-z_])))/',
        ],
        [
            'id' => 'ecdsa',
            'family' => 'ECDSA',
            'hint' => 'Elliptic-curve key or signature: find the curve and what trusts the key',
            'regex' => '/ECDSA|Ecdsa|ecdsa|(?<![A-Za-z0-9])ES(?:256K?|384|512)(?![A-Za-z0-9])|secp(?:256|384|521)[rk]1|prime256v1|(?<![A-Za-z0-9])P-(?:256|384|521)(?![0-9])|OPENSSL_KEYTYPE_EC(?![A-Za-z])|phpseclib3?\\\\Crypt\\\\EC(?![A-Za-z])/',
        ],
        [
            'id' => 'ecdh',
            'family' => 'ECDH',
            'hint' => 'Key agreement or sealed box (X25519/ECDH): find what is encrypted and where it goes',
            'regex' => '/ECDHE?(?![A-Za-z])|ecdh|(?<![A-Za-z0-9])[Xx]25519(?!MLKEM|Kyber)|[Cc]urve25519|(?<![A-Za-z0-9])[Xx]448(?![0-9])|(?i:sodium_crypto_(?:box|kx|scalarmult)(?![a-z])|openssl_pkey_derive)/',
        ],
        [
            'id' => 'eddsa',
            'family' => 'EdDSA',
            'hint' => 'Ed25519/EdDSA signature: find what verifies it and how long it must be trusted',
            'regex' => '/[Ee][Dd]25519|EdDSA|Eddsa|eddsa|(?<![A-Za-z0-9])[Ee]d448|(?i:sodium_crypto_sign(?![a-z]))/',
        ],
        [
            'id' => 'dsa',
            'family' => 'DSA',
            'hint' => 'DSA key or signature',
            'regex' => '/(?<![A-Za-z0-9-])DSA(?![A-Za-z])|ssh-dss|phpseclib3?\\\\Crypt\\\\DSA(?![A-Za-z])/',
        ],
        [
            'id' => 'dh',
            'family' => 'DH',
            'hint' => 'Finite-field Diffie-Hellman',
            'regex' => '/(?<![A-Za-z0-9])DHE?(?![A-Za-z])|OPENSSL_KEYTYPE_DH(?![A-Za-z])|ffdhe[0-9]+|phpseclib3?\\\\Crypt\\\\DH(?![A-Za-z])|[Dd]iffie-?[Hh]ellman/',
        ],
        [
            'id' => 'post-quantum',
            'family' => 'post-quantum',
            'hint' => 'Post-quantum or hybrid algorithm: record it as already migrated, after checking it is used',
            'regex' => '/ML-?KEM|[Mm]lkem|MLKEM|[Kk]yber|ML-?DSA|[Mm]ldsa|MLDSA|[Dd]ilithium|SLH-?DSA|[Ss]lhdsa|SPHINCS|[Ss]phincs|sntrup761|(?<![A-Za-z])XMSS|(?<![A-Za-z])LMS(?![A-Za-z])|(?i:sodium_crypto_kem_)|(?<![A-Za-z])[Xx]-?[Ww]ing(?![a-z])|pqcrypto/',
        ],
        [
            'id' => 'token-signing',
            'family' => 'unknown',
            'hint' => 'Token signing or verification: find the algorithm allowlist and the signing key (HS* is symmetric and not affected)',
            'regex' => '/(?<![A-Za-z])(?:JWT|jwt|JWS|JWE|JWKS?)(?![A-Za-z])|[Pp]aseto|PASETO|signature_algorithm|JWT_ALGO|passport:keys|oauth-(?:private|public)\.key|CryptKey/',
        ],
        [
            'id' => 'saml-xmlsig',
            'family' => 'unknown',
            'hint' => 'SAML or XML signature: find the signature and digest algorithms and the trusted certificates',
            'regex' => '/SAML|[Ss]aml|xmldsig|XMLSecurityKey|SignatureMethod|signatureAlgorithm|xmlseclibs/',
        ],
        [
            'id' => 'mail-signing',
            'family' => 'unknown',
            'hint' => 'Mail signing or encryption (DKIM, S/MIME, PGP): find the key type',
            'regex' => '/DKIM|[Dd]kim|S\/MIME|SMime|(?i:openssl_pkcs7_|openssl_cms_)|gnupg_|Crypt_GPG/',
        ],
        [
            'id' => 'tls-config',
            'family' => 'unknown',
            'hint' => 'TLS settings or pins in code or config: a pinned key, curve list or old protocol version can block a hybrid key exchange',
            'regex' => '/CURLOPT_SSL_CIPHER_LIST|CURLOPT_SSLVERSION|CURLOPT_PINNEDPUBLICKEY|CURL_SSLVERSION_|STREAM_CRYPTO_METHOD_|crypto_method|peer_fingerprint|ciphers[\'"]?\s*[=:]|[\'"]ciphers[\'"]|MYSQL_ATTR_SSL_|ldap_start_tls|ldaps:\/\/|ssl_ecdh_curve|ssl_ciphers|TLSv1(?:\.[0-3])?(?![0-9])|stream_socket_enable_crypto/',
        ],
        [
            'id' => 'crypto-api',
            'family' => 'unknown',
            'hint' => 'Cryptographic API: read the call to find the algorithm',
            'regex' => '/(?<![A-Za-z0-9_])(?:(?i:(?:openssl|sodium_crypto)_[a-z0-9_]++)\s*+\(|(?!OPENSSL_|SODIUM_)(?i:(?:openssl|sodium_crypto)_[a-z0-9_]++)(?:\s*+$|(?=\s*+(?:[\'"#]|\/[*\/]|as(?:\s|$)))))|phpseclib|ParagonIE\\\\|Defuse\\\\Crypto|Lcobucci\\\\JWT|Firebase\\\\JWT|OneLogin\\\\Saml2|Jose\\\\Component/',
        ],
    ];

    /**
     * Composer packages that select or apply public-key cryptography. Not complete: also read the lock file for
     * packages whose names mention crypto, tls, ssl, ssh, jwt, jose, saml, pgp, x509, sign or kem.
     *
     * @var array<string, string> name => what it is
     */
    public const array LIBRARIES = [
        'firebase/php-jwt' => 'JWT signing and verification',
        'lcobucci/jwt' => 'JWT signing and verification',
        'web-token/jwt-framework' => 'JOSE: JWS, JWE, JWK',
        'web-token/jwt-library' => 'JOSE: JWS, JWE, JWK',
        'kelvinmo/simplejwt' => 'JOSE: JWS, JWE, JWK',
        'tymon/jwt-auth' => 'JWT authentication (JWT_ALGO)',
        'php-open-source-saver/jwt-auth' => 'JWT authentication (JWT_ALGO)',
        'lexik/jwt-authentication-bundle' => 'JWT authentication (signature_algorithm)',
        'laravel/passport' => 'OAuth2 server, RSA keys in storage/oauth-*.key',
        'league/oauth2-server' => 'OAuth2 server, RSA signing key (CryptKey)',
        'league/oauth2-client' => 'OAuth2 client, may verify ID tokens',
        'facile-it/php-openid-client' => 'OpenID Connect client, verifies ID tokens',
        'jumbojett/openid-connect-php' => 'OpenID Connect client, verifies ID tokens',
        'phpseclib/phpseclib' => 'RSA, EC, DSA, DH, SSH2 and SFTP',
        'paragonie/sodium_compat' => 'libsodium polyfill: box, sign, kx',
        'paragonie/halite' => 'libsodium wrapper: asymmetric encryption and signatures',
        'paragonie/paseto' => 'PASETO tokens: public tokens are Ed25519',
        'paragonie/ecc' => 'Elliptic-curve cryptography',
        'mdanter/ecc' => 'Elliptic-curve cryptography',
        'simplito/elliptic-php' => 'Elliptic-curve cryptography',
        'paragonie/pqcrypto_compat' => 'Post-quantum: ML-KEM, X-Wing',
        'onelogin/php-saml' => 'SAML signing and verification',
        'robrichards/xmlseclibs' => 'XML signatures and encryption',
        'simplesamlphp/saml2' => 'SAML signing and verification',
        'simplesamlphp/xml-security' => 'XML signatures and encryption',
        'symfony/mailer' => 'Mail transport (TLS) and optional DKIM/S/MIME signing',
        'pear/crypt_gpg' => 'OpenPGP',
        'singpolyma/openpgp-php' => 'OpenPGP',
        'aws/aws-sdk-php' => 'Vendor SDK: TLS, request signing, KMS',
        'google/auth' => 'Vendor SDK: service account keys sign JWTs',
    ];
}
