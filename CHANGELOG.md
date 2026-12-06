# Changelog

## Unreleased

- Input detection with bounded inspection, exclusions, scoring and replaceable policies
- `SecurityMonitor` and privacy-aware `SecurityReport` with reporters for PSR-3, PSR-14, JSON Lines and callbacks
- Progressive detection profiles, optional correlation and framework-specific exclusions
- PSR-15 middleware and opt-in response security headers
- Guards for NUL bytes, header values and paths
- XSS and invisible character sanitizers, plus best-effort data masking
- `DataMasker` masks prefixed and header-style keys (`new_password`, `client_secret`, `X-Api-Key`, `Authorization`, `Cookie`) and
  common log formats: raw query strings, header/YAML/INI lines, JSON-escaped text, var_dump/var_export/serialize dumps,
  connection strings and URL or CLI credentials
- Trusted-proxy aware client IP resolver
- Optional Fail2ban integration with config generator and server check
- `SymmetricEncrypter` with `Keyring` and context binding, plus `MigratingDecrypter` and `RsaPrivateKeyDecryptor` to
  move values written with `openssl_public_encrypt()` to it; `plaintextCheck` rejects PKCS#1 v1.5 values that OpenSSL
  "decrypts" to random bytes; tested against Project Wycheproof vectors
- `CryptoScanner`: first-pass inventory of public-key cryptography in PHP code and Composer files, reporting matched
  terms only and never opening secret or key files
- `php-post-quantum` agent skill: inventory, classification, ranking and safe migration for PHP applications, adapted
  from Factory AI's migrate-post-quantum (see NOTICE.md)
- Agent prompt and migration guide for inventorying asymmetric encryption (`openssl_public_encrypt()` and similar)
