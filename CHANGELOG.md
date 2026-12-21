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
- `ClamAvScanner` scans files with a ClamAV daemon; every answer besides an explicit "OK" throws `ScanFailed`, so a file
  which could not be scanned is never reported as clean
- `UploadValidator` checks an entry of `$_FILES`: real size and media type, matching extension, filename and virus scan
- `FileResponseHeaders` for downloads (RFC 6266 filename) and for sandboxed inline documents
- `SessionLifecycle` (new session ID, complete logout; both throw without an active session) and `SessionCsrfToken`
- Optional Fail2ban integration with config generator and server check
- `SymmetricEncrypter` with `Keyring` and context binding, plus `MigratingDecrypter` and `RsaPrivateKeyDecryptor` to
  move values written with `openssl_public_encrypt()` to it; the optional `plaintextCheck` can reject PKCS#1 v1.5
  values that OpenSSL "decrypts" to random bytes, but does not prove that a value is genuine; tested against Project
  Wycheproof vectors
- `CryptoScanner`: first-pass inventory of public-key cryptography in PHP code and Composer files, reporting matched
  terms only, not opening files with common secret or key names, and listing skipped content as `not-examined`
- `php-post-quantum` agent skill: inventory, classification, ranking and safe migration for PHP applications, adapted
  from Factory AI's migrate-post-quantum (see NOTICE.md)
- Agent prompt and migration guide for inventorying asymmetric encryption (`openssl_public_encrypt()` and similar)
- Security audit: the command, SQL and template rules and `DataMasker` need linear time for padded input (long runs of
  line breaks, dashes, `{{` or opened blocks); before, such padding disabled a rule (PCRE limit) or needed seconds
- `DataMasker` masks a block without an end (CDATA section, JSON object or array, var_dump/print_r/var_export block,
  Xdebug string) up to the end of the input
- The correlation storages are bounded: `InMemoryStorage` keeps at most 10,000 identities and `FileStorage` removes the
  files of expired identities (`FileStorage::purge()`)
- `NullByteGuard::assertNoneInArray()` also checks `stdClass` objects and `SecurityHeaders` rejects invalid header names
- Levels: `Standard`, `Strict` and `Max` block if a rule could not run, also with `withBlockIncomplete(false)`
  (`Policy::enforce(blockFailed: ...)`, by default like `blockIncomplete`); a failed report-only rule never blocks
- Levels: `Standard` blocks a single `CMD-001` finding
- Levels: `Strict` and `Max` inspect all request headers besides `Authorization` and `Proxy-Authorization`; the other
  levels and `IntrusionDetector::defaults()` keep `User-Agent` and `Referer` with the new `Exclusion::headersExcept()`.
  `RequestInput` now contains all these headers, so a detector built without this exclusion inspects them
- The media type which the client sent for an upload is inspected. The locations of PSR-7 uploads changed from
  `file_name.<field>` to `file_name.<field>.name` and `file_name.<field>.type`
- `SecurityProfile::withPreview()` records what a stricter level would decide (`preview_decision` in the report) without
  enforcing it
- `php-security level:advise --reports=FILE [--level=LEVEL]` counts what each level would block of recorded reports
- Requires `voku/anti-xss` ^4.2 (with `voku/portable-utf8` ^7.0 and `voku/portable-ascii` ^3.0), which closes several
  XSS-filter bypasses; a quoted `href` / `src` that contains XSS is now emptied by `XssSanitizer`
