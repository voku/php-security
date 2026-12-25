# Safe output

Every place in a page needs its own filter. There is no filter which makes a text safe for all places.

| Place                                           | Use                                                     |
|-------------------------------------------------|---------------------------------------------------------|
| Text in HTML: `<p>...</p>`                      | `Escaper::html($text)`                                  |
| Attribute value: `title="..."`                  | `Escaper::attribute($text)`                             |
| Link or image URL: `href="..."`, `src="..."`    | `Escaper::url($url)`                                    |
| One value in a URL: `?q=...`                    | `rawurlencode($value)` or `http_build_query($values)`   |
| Data in `<script>`                              | `Escaper::js($data)`                                    |
| HTML from users, e.g. from a rich text editor   | see [HTML from users](#html-from-users), only between tags |
| CSS, JavaScript code, tag and attribute names   | no filter: choose from a list of your own known values  |

Escape when you write the page, not when you store the text: only then the place is known. If your template engine escapes
by default, e.g. Twig, keep that enabled and do not escape twice.

## Escaper

```php
use voku\PhpSecurity\Escaping\Escaper;

?>
<h1><?= Escaper::html($title) ?></h1>
<a href="<?= Escaper::url($website) ?>" title="<?= Escaper::attribute($name) ?>">Website</a>
<a href="/search?q=<?= rawurlencode($query) ?>">Search</a>
<script>const user = <?= Escaper::js($user) ?>;</script>
<button data-user="<?= Escaper::attribute(Escaper::js($user)) ?>">Show</button>
```

- Always write the quotes around an attribute value. `Escaper::js()` already contains the quotes of a JavaScript string.
- `Escaper::url()` returns an empty string for URLs such as `javascript:`. It allows `http`, `https`, `mailto`, `tel` and relative
  URLs; pass a `UrlAllowlist` to change this. It does not check the host, so do not use it for scripts, frames or redirects.
- `Escaper::attribute()` is not enough for `style`, `srcdoc` and event handlers such as `onclick`. Read the data from a `data-*`
  attribute in your script instead.

## HTML from users

|                 | `RepairingXssSanitizer`                              | `SymfonyHtmlSanitizer`                           |
|-----------------|------------------------------------------------------|--------------------------------------------------|
| For             | input which you trust a bit, e.g. from your editors  | input from anybody, e.g. comments                |
| Removes         | what [voku/anti-xss] knows as an attack              | everything which is not in the list              |
| Keeps           | everything else, e.g. `class`, `data-*`, own tags    | only allowed tags, attributes and URL schemes    |
| Broken HTML     | is repaired by [voku/simple_html_dom]                | is repaired                                      |
| Install         | `composer require voku/simple_html_dom`              | `composer require symfony/html-sanitizer`        |

```php
use voku\PhpSecurity\Escaping\Escaper;
use voku\PhpSecurity\Sanitization\RepairingXssSanitizer;
use voku\PhpSecurity\Sanitization\SanitizationFailed;

$sanitizer = new RepairingXssSanitizer(); // or new SymfonyHtmlSanitizer()

try {
    $html = $sanitizer->sanitize($article)->value;
} catch (SanitizationFailed) {
    $html = Escaper::html($article);
}

echo '<div class="article">' . $html . '</div>';
```

- Insert the result only between tags, e.g. in a `div`. It is not safe in an attribute, in `<script>` or in `<style>`.
- Do not change the result, e.g. with another HTML library or with `str_replace()`: a change can bring an attack back.
- `wasModified` does not mean that there was an attack: it is also true if only the notation changed, e.g. from `<p>text` to
  `<p>text</p>`.
- Send a [Content-Security-Policy](components.md) as a second line of defense.

### RepairingXssSanitizer

It cleans the HTML, repairs it and cleans it again, until neither anti-xss nor the repair changes the result anymore. If this is not the
case after five rounds, it throws `SanitizationFailed`. So all tags are closed, all values are quoted, and anti-xss has the last word.

- anti-xss knows attacks, not your page: `class`, `id` and `data-*` are kept, and scripts and styles of your page can use them. Some
  libraries show a `data-*` value as HTML.
- Pass your own `XssSanitizer` to change the rules, e.g. `new RepairingXssSanitizer(new XssSanitizer(['style']))` to keep `style`.
- Use it for parts of a page, not for a whole page with `<html>` and `<body>`.
- HTML with more than 255 nested tags is cut at this depth.
- The `XssSanitizer` alone does not repair: an open tag or quote stays open and can change the rest of your page. Use it with
  `isXssFound()` if you want to know whether there was an attack.

### SymfonyHtmlSanitizer

By default it keeps the tags and attributes which Symfony lists as safe, with relative URLs. Pass your own list with Symfony's
`HtmlSanitizerConfig`:

```php
use Symfony\Component\HtmlSanitizer\HtmlSanitizerConfig;
use voku\PhpSecurity\Sanitization\SymfonyHtmlSanitizer;

$sanitizer = new SymfonyHtmlSanitizer(
    (new HtmlSanitizerConfig())
        ->allowElement('p')
        ->allowElement('a', ['href'])
        ->allowLinkSchemes(['https']),
);
```

- Symfony cuts a text which is too long, and returns an empty text for malformed UTF-8. This class throws `SanitizationFailed` instead. The
  limit is 100,000 bytes, or the `maxInputLength` of your config (Symfony's default is 20,000).
- The content of a tag which is not allowed is removed too. Use `blockElement()` in your config to keep the content.
- Images are allowed by default. They load from any host, so the host sees the readers, and a relative URL calls your own
  application.

[voku/anti-xss]: https://github.com/voku/anti-xss
[voku/simple_html_dom]: https://github.com/voku/simple_html_dom
