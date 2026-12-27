# Changelog

## 0.5.0

- New: [adapter for Laravel](docs/laravel.md) with the middleware `InspectRequest`, `config/php-security.php`, the validation rules `SafeUpload`
  (type, size and virus scan) and `PlainText`, and `php artisan php-security:check`. Nothing is inspected until you add the middleware.
  Laravel 12 and 13 need [one more line](docs/laravel.md) in your `composer.json`, which [can change the slugs](docs/laravel.md#why-the-alias-for-portable-ascii)
  of e.g. Greek or Russian texts
- New: `RequestInput::fromHttpFoundation()` for Symfony and Laravel, and `withoutBody()` for bodies which nobody can inspect
- Security: JSON whose content type says that it is a form is inspected completely. PHP reads only a part of such a body as a form, so
  `fromGlobals()`, `fromGlobalsWithJsonFallback()` and `fromPsr7()` missed the rest, but an application which decodes the body itself gets all of it.
  A list was only reported as "not inspected". `fromPsr7()` can do this only if the body can be read again
- Fix: `fromGlobalsWithJsonFallback()` inspects JSON which is only a text, a number or `null`, and no longer reports it as "not inspected"

## 0.4.0

- New: `RepairingXssSanitizer` removes known attacks with `voku/anti-xss` and then repairs the HTML with `voku/simple_html_dom`. It returns the
  result only if anti-xss finds nothing in the repaired HTML and a second repair changes nothing
- New: `SymfonyHtmlSanitizer` keeps only allowed tags and attributes with `symfony/html-sanitizer`. Both packages are optional
- New: `Escaper` with one method for each place in a page: `html()`, `attribute()`, `url()` and `js()`
- New: `UrlAllowlist` checks the scheme of URLs for links and images in the way in which browsers read it
- Documentation: [which filter for which place in a page](docs/output.md)

## 0.3.0

After a second review of the encryption. The format did not change: all `psec1.` values stay readable.

**Upgrading:**

- `encrypt()`, `decrypt()` and `reencrypt()` of `SymmetricEncrypter` and `MigratingDecrypter` need a context. Pass `''` for
  values which were encrypted without one; it is still the same value
- `RsaPrivateKeyDecryptor` needs a `plaintextCheck` for `RsaPadding::Pkcs1v15Insecure`, and does not accept public or other keys
- `Decrypted` cannot be serialized

Changes:

- Security: with PKCS#1 v1.5 padding and a wrong key or padding, OpenSSL returns random bytes instead of an error, and
  `reencrypt()` stored them as genuine values. Now a check of the plaintext is required
- Fix: `RsaPrivateKeyDecryptor` does not wait for input anymore if the key is encrypted and no passphrase was passed
- Security: `var_export()`, array casts and `dump()` do not show the bytes of an `EncryptionKey` anymore
- `CryptoScanner` finds functions in any case, before a comment, in quotes and with an alias, reads `.php3` to `.php8` and PHP files
  without an extension such as `bin/console`, does not open `secrets.php5` or `passwords`, and does not count a line twice after characters such as "Å"
- Documentation: leaked keys, older values of the same row, copied legacy values, PKCS#1 v1.5 and OpenSSL versions, backups

## 0.2.1

Only `FileStorage` changed, after an independent review of it.

- Fix: the stored events of a client are not lost anymore if the disk is full or the process is killed while they are written.
  A damaged file is reported and repaired with the entries which are still in it
- Fix: an event which is recorded right after `reset()` is not lost anymore if expired files are removed at the same time
- Fix: more than 1000 events of a client do not push out older ones: events of the same second are one entry, and with too
  many entries the ones close to each other are merged. Events with the score 0, e.g. from `AnomalyTracker::trackInspection()` for a clean
  request, are not stored; with them, a client could clear its own score
- Fix: `onFailure` is called at the end of a method and without a lock. Since 0.2.0, a callback which throws kept a damaged file
  forever and stopped the removal of expired files, and a callback which used the storage itself could wait forever
- Fix: `reset()` and `purge()` report files which they cannot remove, and `getScore()` does not report a file which is just
  being created
- Fix: a very long window such as `PHP_INT_MAX` works again
- While processes of 0.1.1 or older still use the same directory, events can be lost: restart PHP-FPM after the update

## 0.2.0

**Upgrading:** check log filters and alerts which use the names in `location` (`body.field?name` is now `body.[name]`), and
code which relies on `FileResponseHeaders` keeping existing headers (pass `overwrite: false`).

- Security: a report does not contain the body anymore if JSON or text is sent as a form (e.g. `curl -d` without a content
  type). PHP makes field names out of it, and they were part of `location`. A name with other characters than
  `A-Z a-z 0-9 _ -` is now `[name]`, like all names below it; before, only these characters were replaced
- Security: the headers of `FileResponseHeaders` replace existing ones by default. Before, `applyToPsr7()` kept the CSP,
  the content type and the disposition of the response, so `sandboxedInline()` could be without its sandbox, and `send()`
  sent both. `overwrite: false` still keeps them. The other `SecurityHeaders` did not change
- Security: `FileStorage` reports if it cannot read or write events: in the PHP error log, or to the new `onFailure`. Before,
  correlation stopped without a notice
- Fix: trackers with different windows can use the same directory of a `FileStorage`. Before, the shorter one removed the
  events of the longer one
- Fix: `FileStorage` does not lose an event anymore if another process removes the expired file at the same time
- `InvisibleCharacterSanitizer` also removes soft hyphens, the marks U+200E, U+200F and U+061C, U+180E, and tag characters
  (besides the flags of England, Scotland and Wales)

## 0.1.1

- Security: `DataMasker` masks an array or object key with a sensitive word anywhere in it: `user[password]`,
  `form[api][key]`, `user password`, `password.hash` and words after more than 64 characters. Before, their values stayed
  readable. Nested arrays such as `['user' => ['password' => '...']]` and text such as `user[password]=...` were always masked.
  Words with up to 4 characters (`pass`, `auth`, ...) still need a word boundary: `user[pass]`, but not `mypass`
- Fix: `DataMasker` does not walk a shared or cyclic `stdClass` or `JsonSerializable` object again for every reference. Before,
  it could run out of memory or need very long

## 0.1.0

First release. Early development: APIs may change, and there was no independent security review.

**Requirements:** PHP 8.3 or newer and `voku/anti-xss` ^4.2 (with `voku/portable-utf8` ^7.0 and `voku/portable-ascii` ^3.0).
Laravel (up to and including 13) requires `voku/portable-ascii` ^2.0, so Composer cannot install this package in a Laravel project yet.

### Detection

- Input detection with bounded inspection, exclusions, scoring and replaceable policies. The rules
  and `DataMasker` are hardened against input which makes patterns slow or fail (ReDoS)
- `SecurityProfile` with the levels `Observe`, `Basic`, `Standard`, `Strict` and `Max`:
  - `Standard` and above block a single `CMD-001` finding, and block if a rule could not run, also with
    `withBlockIncomplete(false)`; a failed report-only rule never blocks
  - `Strict` and `Max` inspect all request headers besides `Authorization` and `Proxy-Authorization`; the other levels and
    `IntrusionDetector::defaults()` inspect only `User-Agent` and `Referer`. `RequestInput` contains all these headers, so
    use `Exclusion::headersExcept()` for a detector of your own
- `SecurityProfile::withPreview()` records what a stricter level would decide (`preview_decision` in the report) without
  enforcing it, and `php-security level:advise --reports=FILE [--level=LEVEL]` counts what each level would block of
  recorded reports
- Field names, uploaded file names and the media type which the client sent for an upload are inspected too
- Password fields (`password`, `new_password`, ...) are excluded from the heuristic rules only at the top level of the
  body, because the client chooses the keys of a list (`ids[password]`). Exclude a nested password of your own form with
  `Exclusion::field('user.password', ...)`
- `RequestInput::fromPsr7()` reports a body which was not parsed as incomplete, also if the PSR-7 library returns an empty
  array for it (e.g. Guzzle and Laminas for JSON). A request without a body is not incomplete, also if the library does not
  know the size of the body (e.g. Laminas, Nyholm and Slim)
- Framework-specific exclusions, and optional correlation of repeated events with bounded storages
- PSR-15 middleware

### Reporting

- `SecurityMonitor` and privacy-aware `SecurityReport` with reporters for PSR-3, PSR-14, JSON Lines and callbacks
- `DataMasker` masks secrets in arrays and in common log formats: prefixed and header-style keys (`new_password`,
  `client_secret`, `X-Api-Key`, `Authorization`, `Cookie`), raw query strings, header/YAML/INI lines, JSON-escaped text,
  var_dump/var_export/serialize dumps, connection strings and URL or CLI credentials. A block without an end is masked up
  to the end of the input. Masking is best effort
- Optional Fail2ban integration with config generator and server check

### Guards, sanitizers and HTTP

- Guards for NUL bytes, header values and paths
- `XssSanitizer`, based on `voku/anti-xss`, and a sanitizer for invisible characters
- Trusted-proxy aware client IP resolver
- Opt-in response security headers, and `FileResponseHeaders` for downloads (RFC 6266 filename) and for sandboxed inline
  documents
- `SessionLifecycle` (new session ID, complete logout; both throw without an active session) and `SessionCsrfToken`

### Uploads

- `UploadValidator` checks an entry of `$_FILES`: real size and media type, matching extension, filename and virus scan
- `ClamAvScanner` scans files with a ClamAV daemon; every answer besides an explicit "OK" for the complete file throws
  `ScanFailed`, so a file which could not be scanned is never reported as clean

### Encryption

- `SymmetricEncrypter` with `Keyring` and context binding, plus `MigratingDecrypter` and `RsaPrivateKeyDecryptor` to
  move values written with `openssl_public_encrypt()` to it; the optional `plaintextCheck` can reject PKCS#1 v1.5
  values that OpenSSL "decrypts" to random bytes, but does not prove that a value is genuine; tested against Project
  Wycheproof vectors
- `CryptoScanner`: first-pass inventory of public-key cryptography in PHP code and Composer files, reporting matched
  terms only, not opening files with common secret or key names, and listing skipped content as `not-examined`
- `php-post-quantum` agent skill: inventory, classification, ranking and safe migration for PHP applications, adapted
  from Factory AI's migrate-post-quantum (see NOTICE.md)
- Agent prompt and migration guide for inventorying asymmetric encryption (`openssl_public_encrypt()` and similar)
