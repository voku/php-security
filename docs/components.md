# Components

The components can be used independently or together. They do not automatically modify application input.

- **Guards:** `NullByteGuard`, `HeaderValueGuard` and `PathGuard` reject invalid inputs by throwing `GuardViolation`.
  `PathGuard::resolveInside()` resolves existing paths and follows symlinks before checking containment; the directory
  must remain stable between the check and use.
- **Safe output:** `Escaper` escapes a text for one place in a page: HTML, attributes, URLs or JavaScript. For HTML from
  users, `RepairingXssSanitizer` removes known attacks and repairs the HTML, and `SymfonyHtmlSanitizer` keeps only allowed tags and
  attributes. See [Safe output](output.md).
- **Sanitizers:** `XssSanitizer` uses `voku/anti-xss` and returns a value with a modification flag.
  `InvisibleCharacterSanitizer` removes selected invisible characters. Sanitization does not replace contextual output
  encoding or validation. `DataMasker` can reduce exposure in arrays and recognizable text, but text masking is best
  effort; avoid logging secrets in the first place.
- **Client IP:** `ClientIpResolver` uses the peer address unless explicitly configured trusted proxies permit it to
  interpret forwarded addresses. It returns `null` when the client cannot be established safely.
- **Response headers:** `SecurityHeaders` provides configurable header sets. Evaluate CSP, HSTS, framing and cross-origin
  settings against your deployment before enabling restrictive settings.
- **Uploads:** `UploadValidator` checks size, media type, extension and name of one `$_FILES` entry and can use a
  `VirusScanner`. See [Uploads and downloads](#uploads-and-downloads). In Laravel, use the rule [`SafeUpload`](laravel.md#uploads-with-a-virus-scan).
- **Downloads:** `FileResponseHeaders` builds the headers for untrusted files, as attachment or as sandboxed document.
  They replace headers which are already set.
- **Session:** `SessionLifecycle::regenerate()` after a login or role change, `SessionLifecycle::destroy()` for the logout
  (both need an active session and throw otherwise).
  `SessionCsrfToken` keeps one token per session; call `rotate()` together with `regenerate()`.
- **Correlation:** `AnomalyTracker` and `CorrelatingPolicy` can track repeated events using configured storage and identity.
  Consider shared addresses, storage lifecycle and availability before enabling correlation-based blocking.
  If `FileStorage` cannot read, write or remove a file, the request goes on and the failure is written to the PHP error log; pass
  `onFailure` to handle it, e.g. to throw (it is called without a lock). Then repeated events are not counted, so watch for it.
- **Encryption:** `SymmetricEncrypter` replaces `openssl_public_encrypt()` where the same trusted application encrypts
  and decrypts; `MigratingDecrypter` migrates existing values. See [Replacing `openssl_public_encrypt()`](crypto.md).
- **Crypto inventory:** `CryptoScanner` lists places in a PHP project and its Composer files that mention public-key
  cryptography, for a person or agent to read. It reports only matched terms, does not open files with
  common secret or key names, and lists skipped content as `not-examined`. See the [PHP post-quantum skill](../skills/php-post-quantum/SKILL.md).
- **Confirmed events:** the optional [Fail2ban integration](fail2ban.md) logs application-confirmed events separately
  from heuristic detection findings.

## Uploads and downloads

```php
use voku\PhpSecurity\Http\FileResponseHeaders;
use voku\PhpSecurity\Upload\ClamAvScanner;
use voku\PhpSecurity\Upload\UploadValidator;

$validator = new UploadValidator(
    allowedTypes: ['image/png' => ['png'], 'image/jpeg' => ['jpg', 'jpeg']],
    maxBytes: 5_000_000,
    scanner: new ClamAvScanner('unix:///var/run/clamav/clamd.ctl'),
);

$rejection = $validator->validate($_FILES['avatar']);
if ($rejection !== null) {
    // show your own message for the UploadRejection case
}

// later, for the download
FileResponseHeaders::attachment($originalName, 'image/png')->send();
```

- `validate()` throws `ScanFailed` if the scanner is not reachable, too slow or reports an error. Do not accept the upload
  then. `scanner: null` is an explicit decision for uploads without a scan.
- Store uploads below a generated name outside of the document root. A matching media type does not prove that a file is
  harmless.
- `ClamAvScanner` sends the content to the daemon, so the daemon needs no access to the temporary file. Files above its
  `StreamMaxLength` fail. ClamAV reports files above `MaxFileSize` or `MaxScanSize` and encrypted archives as clean unless
  `AlertExceedsMax` and `AlertEncrypted` are enabled in `clamd.conf`.
- The media type check needs the PHP extension `fileinfo`.
