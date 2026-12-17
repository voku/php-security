# Agent prompt: inventory of asymmetric encryption

A prompt for a coding agent (or a human reviewer) that finds and classifies every use of asymmetric encryption, such as
`openssl_public_encrypt()`, in a PHP codebase. It only collects facts and changes no code. The classification
decides what replaces each call site; see [What to do with the result](#what-to-do-with-the-result).

For a full inventory of a PHP application (signatures, tokens, TLS settings and Composer dependencies as well), with
severity rules and a first-pass scanner, use the [PHP post-quantum skill](../../skills/php-post-quantum/SKILL.md).

This is migration guidance, not a cryptographic review. It does not replace one.

## The prompt

```text
Find every use of asymmetric encryption in this PHP codebase and classify it.
Search: openssl_public_encrypt, openssl_private_decrypt, openssl_private_encrypt,
openssl_public_decrypt, openssl_seal, openssl_open, openssl_pkcs7_encrypt,
openssl_pkcs7_decrypt, openssl_cms_encrypt, openssl_cms_decrypt,
sodium_crypto_box*, sodium_crypto_box_seal*, phpseclib RSA/EC classes,
defuse/php-encryption KeyProtectedByPassword, plus any vendor/ wrapper we call.
Exclude vendor/ code itself, but list which of our files call into it.

For EACH call site report:
1. File:line, the wrapping class/function, and every caller of it.
2. What is encrypted: a data key (envelope) or the payload itself? Max size?
3. Who encrypts and who decrypts? Same application/server/trust domain, or
   different parties (e.g. web server encrypts, only an offline admin decrypts)?
4. Where the ciphertext lives: DB table.column (type + length), file, cookie,
   header, queue, API. How long is it retained? Can it be re-encrypted?
5. Padding used. Flag OPENSSL_PKCS1_PADDING or a missing padding argument
   (the default is PKCS#1 v1.5) as a CURRENT vulnerability, independent of PQ.
6. Is openssl_private_encrypt / public_decrypt actually being used as a
   signature? If so, mark it "signature", not "encryption".
7. Is there a version/key-id stored next to the ciphertext? How is the
   private key stored and loaded?
8. Existing tests covering it.

Output a table, then group sites into:
 A) same party encrypts and decrypts
 B) different parties, envelope encryption (RSA wraps a symmetric key)
 C) different parties, RSA encrypts data directly
 D) actually a signature
 E) different parties, public-key encryption without RSA (sodium_crypto_box*,
    sealed boxes, ECDH/ECIES)
Do not change any code.
```

## What to do with the result

**A: the same party encrypts and decrypts.** Asymmetric encryption is not needed. Use symmetric authenticated
encryption, for example `sodium_crypto_aead_xchacha20poly1305_ietf_encrypt()`, with a key from your secret store or
KMS. Symmetric encryption with 256-bit keys is not the target of the post-quantum migration, so this works today with
`ext-sodium` and does not need new cryptography. This package provides it as `SymmetricEncrypter`, with
`MigratingDecrypter` for existing values: see [Replacing `openssl_public_encrypt()`](../crypto.md).

**B: different parties, envelope encryption.** This needs a post-quantum replacement: a hybrid KEM such as X-Wing
(X25519 + ML-KEM-768), followed by key derivation and authenticated encryption, which is the shape of HPKE (RFC 9180).

- Files and backups: use [age](https://github.com/FiloSottile/age) with a post-quantum recipient.
- Application data: use a maintained library that implements a defined format on top of the KEM, such as one built on
  PHP's Sodium KEM functions or `paragonie/pqcrypto_compat`. Check its release and audit status first. Do not combine
  KEM, KDF and AEAD yourself.
- If the payload does not authenticate the wrapped key or its key ID (for example as additional data), only the data
  keys need re-wrapping and the payloads stay as they are. Check the format first: otherwise the payloads no longer
  verify and must be re-encrypted too, with a fresh nonce.

**C: different parties, RSA encrypts the data directly.** Move to the design of B: encrypt the data with a symmetric
key and wrap only that key. This needs a one-time decrypt and re-encrypt. If the
reader turns out to be the same application after all, it is group A.

**D: actually a signature.** Treat it as a signature migration (Ed25519 now, ML-DSA once your libraries support it),
not as an encryption migration.

**E: different parties, public-key encryption without RSA.** Sealed boxes, `sodium_crypto_box()` and ECDH-based schemes
use elliptic curves, which quantum computers break as well. The target is the design of B. There is no drop-in
post-quantum sealed box in PHP: use a maintained library or format, or wait for one, but do not build it yourself. Existing
payloads need a one-time decrypt and re-encrypt by the party that holds the private key. `sodium_crypto_box()` also
authenticates the sender, which a KEM alone does not: plan a replacement for that too.

**Findings for item 5 come first.** PKCS#1 v1.5 encryption padding is exposed to padding-oracle attacks today, with no
quantum computer involved.

## Migration steps for A, B, C and E

1. Store a format version and key ID with each ciphertext and authenticate them as part of it.
2. Make column sizes, headers and payload limits large enough first. An X-Wing encapsulation alone adds about 1.1 KB.
3. Deploy readers for both the old and the new format everywhere first. Only then write the new format.
4. Migrate or re-wrap existing records in a background job and check that none are left.
5. Remove the old read path and retire the old private key.
6. Re-encrypting your copy does not protect copies an attacker already holds. Rotate secrets that were stored under
   the old scheme if their exposure would still matter.
