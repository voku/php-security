# Laravel

For Laravel 12 and 13. Laravel finds the service provider itself, but **installing the package inspects nothing** until you add the
middleware.

```sh
composer require voku/php-security "voku/portable-ascii:3.1.5 as 2.1.1"
php artisan vendor:publish --tag=php-security-config
```

## Inspect requests

```php
// bootstrap/app.php
use voku\PhpSecurity\Laravel\InspectRequest;

->withMiddleware(function (Middleware $middleware): void {
    $middleware->web(prepend: InspectRequest::class);
    $middleware->api(prepend: InspectRequest::class);
})
```

This inspects the path, the query, the form or JSON body, cookies, names and types of uploaded files, and headers. PHP puts the headers
into `$_SERVER`, so this covers server variables such as `HTTP_USER_AGENT` and `HTTP_REFERER`. Up to the Standard level these are the only
two headers which are inspected, from Strict on it is every header besides credentials.

The input is never changed. Without a change of the configuration nothing is blocked either: the level is `observe`, and the reports go to
your log. When you know your false positives, raise the level:

```ini
PHP_SECURITY_LEVEL=standard
PHP_SECURITY_PREVIEW=strict
```

Do your routes have a rate limit (`throttle`)? Then let it count first, so that nobody can keep the inspection busy:

```php
$middleware->prependToPriorityList(before: SubstituteBindings::class, prepend: InspectRequest::class);
```

`php artisan php-security:check` lists the routes which are not inspected. As global middleware (`$middleware->append()`) it also sees
requests without a route, e.g. of scanners which look for `/wp-login.php`, but then the reports do not say which route a request was for.

### False positives

```php
// config/php-security.php
'exclusions' => [
    ['field' => 'article.html', 'rules' => ['XSS-001'], 'source' => 'body', 'paths' => ['admin/articles*']],
],
'opaque_bodies' => ['webhooks/*', 'api/files/*/chunks/*'],
```

- `field` works like [`Exclusion::field()`](detection.md#false-positives). Without `rules`, it is excluded from all rules.
  `**` alone would switch off everything, so it needs `rules`, a `source` or `paths`.
- `paths` are the ones of `$request->is()`: `*` also matches `/`. No leading slash. An unknown option or a value of the
  wrong kind is an error and is never ignored. Only the IDs of the rules are not checked: a wrong one excludes nothing.
- `opaque_bodies` are bodies which nobody can inspect: raw bytes, encrypted content, or a webhook whose signature you verify. Without
  this, each of them is reported as incomplete, and blocked from Strict on.
- Encrypted values or keys in JSON are ordinary text for the rules. If they are longer than `limits.value_bytes`, raise the limits.

### A blocked request

It ends with the exception `RequestBlocked` (status 403), so Laravel shows its page or answers with JSON. Your own answer:

```php
->withExceptions(function (Exceptions $exceptions): void {
    $exceptions->render(fn (RequestBlocked $blocked) => response()->view('blocked', ['reference' => $blocked->report->id], 403));
})
```

Do not show what was found, it would only help to tune the attack.

### Reports

Every report goes to `log_channel` and is dispatched as an event. It contains the route pattern, the rules and the names of the fields, but
no input, and the address of the client only with `report_client_ip`. See [reporting](reporting.md#the-report).

```php
Event::listen(function (SecurityReport $report): void { /* count it, or put a mail into a queue */ });
```

In a controller: `$request->attributes->get(SecurityReport::class)`.

### Your own rules

```php
$this->app->extend(SecurityProfile::class, fn (SecurityProfile $profile) => $profile->withAddedRules([new MyRule()], reportOnly: true));
```

## Uploads with a virus scan

```php
use voku\PhpSecurity\Laravel\Rules\SafeUpload;

$request->validate([
    'photo' => ['required', SafeUpload::images(maxBytes: 5_000_000)],
    'contract' => ['required', new SafeUpload(['application/pdf' => ['pdf']], maxBytes: 20_000_000)],
]);
```

The rule reads size and type from the file, compares the type with the extension, and lets [ClamAV](components.md#uploads-and-downloads) scan it:

```ini
CLAMAV_ADDRESS=unix:///var/run/clamav/clamd.ctl
```

- If the scanner cannot be reached or did not read everything, the upload is refused, and the reason goes to your exception handler.
- Without `CLAMAV_ADDRESS` the rule throws. `->withoutVirusScan()` is the explicit decision against a scan.
- `php artisan php-security:check` sends the harmless test file of [eicar.org] to the scanner and fails if it is not found. Run it after
  every deployment.
- For another scanner, or in your tests, bind your own `voku\PhpSecurity\Upload\VirusScanner`.
- A scanner cannot look into encrypted content. If files are encrypted in the browser, the server has nothing to scan: check the type in
  the browser, before the encryption and again after the decryption.

## Text from users

```php
use voku\PhpSecurity\Laravel\Rules\PlainText;

'name' => ['required', 'max:100', new PlainText()],
'message' => ['required', 'max:5000', new PlainText(multiline: true)],
```

It refuses HTML tags, control characters and hidden characters. The latter can make `photogpj.exe` look like `photoexe.jpg`, or hide
instructions for an LLM. What protects a page against XSS is still the escaping: `{{ $name }}` in Blade, and [`Escaper`](output.md) for JavaScript and URLs.

For HTML from users, clean it with a list of allowed tags before you print it with `{!! !!}`, see [safe output](output.md).

## Why the alias for portable-ascii?

This package needs `voku/anti-xss` 4.2 and that needs `voku/portable-ascii` ^3, but Laravel still asks for ^2. The alias tells Composer that
version 3 may take its place. An alias is only for one exact version, so update it by hand.

**This can change your URLs.** Laravel uses the package for `Str::slug()`, `Str::ascii()`, `Str::transliterate()` and `Str::isAscii()`, and
version 3 writes some letters differently, above all Greek, Hindi, Burmese and some Cyrillic and Arabic ones:

| | version 2 | version 3 |
|---|---|---|
| `Str::slug('Χανιά')` | `xania` | `chania` |
| `Str::slug('Юлия')` | `iuliia` | `yuliia` |
| `Str::slug('हिन्दी')` | `hanatha` | `hindi` |
| `Str::slug('1 ¼ Tassen')` | `1-tassen` | `1-14-tassen` |

Slugs which you have saved stay as they are. If your application creates them again for each request, or looks something up with them, check
this before you update. The letters of German, French, Spanish, Polish, Turkish or Vietnamese give the same slugs as before.

Do not get around this with `voku/anti-xss` 4.1: it does not have all fixes of 4.2, and up to 4.1.52 a crafted text of 4 KB keeps it busy
for seconds. The inspection reads what anybody sends.

## Not part of this adapter

Trusted proxies and hosts: use Laravel's `$middleware->trustProxies()` and `$middleware->trustHosts()`. Otherwise the client chooses its
address and the host of the links which your application generates. CSRF, sessions, encryption and rate limits: Laravel has its own.

[eicar.org]: https://www.eicar.org/download-anti-malware-testfile/
