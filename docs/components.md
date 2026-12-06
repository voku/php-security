# Components

The components can be used independently or together. They do not automatically modify application input.

- **Guards:** `NullByteGuard`, `HeaderValueGuard` and `PathGuard` reject invalid inputs by throwing `GuardViolation`.
  `PathGuard::resolveInside()` resolves existing paths and follows symlinks before checking containment; the directory
  must remain stable between the check and use.
- **Sanitizers:** `XssSanitizer` uses `voku/anti-xss` and returns a value with a modification flag.
  `InvisibleCharacterSanitizer` removes selected invisible characters. Sanitization does not replace contextual output
  encoding or validation. `DataMasker` can reduce exposure in arrays and recognizable text, but text masking is best
  effort; avoid logging secrets in the first place.
- **Client IP:** `ClientIpResolver` uses the peer address unless explicitly configured trusted proxies permit it to
  interpret forwarded addresses. It returns `null` when the client cannot be established safely.
- **Response headers:** `SecurityHeaders` provides configurable header sets. Evaluate CSP, HSTS, framing and cross-origin
  settings against your deployment before enabling restrictive settings.
- **Correlation:** `AnomalyTracker` and `CorrelatingPolicy` can track repeated events using configured storage and identity.
  Consider shared addresses, storage lifecycle and availability before enabling correlation-based blocking.
- **Encryption:** `SymmetricEncrypter` replaces `openssl_public_encrypt()` where the same application encrypts and
  decrypts; `MigratingDecrypter` migrates existing values. See [Replacing `openssl_public_encrypt()`](crypto.md).
- **Crypto inventory:** `CryptoScanner` lists places in a PHP project and its Composer files that mention public-key
  cryptography, for a person or agent to read. It reports only matched terms and never opens secret or key files.
  See the [PHP post-quantum skill](../skills/php-post-quantum/SKILL.md).
- **Confirmed events:** the optional [Fail2ban integration](fail2ban.md) logs application-confirmed events separately
  from heuristic detection findings.
