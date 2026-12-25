# Safe output

Every place in a page needs its own filter. There is no filter which makes a text safe for all places.

| Place                                           | Use                                                     |
|-------------------------------------------------|---------------------------------------------------------|
| Text in HTML: `<p>...</p>`                      | `Escaper::html($text)`                                  |
| Attribute value: `title="..."`                  | `Escaper::attribute($text)`                             |
| Link or image URL: `href="..."`, `src="..."`    | `Escaper::url($url)`                                    |
| One value in a URL: `?q=...`                    | `rawurlencode($value)` or `http_build_query($values)`   |
| Data in `<script>`                              | `Escaper::js($data)`                                    |
| HTML from users, e.g. from a rich text editor   | `HtmlSanitizer::sanitize($html)`, only between tags     |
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

## HtmlSanitizer

```php
use voku\PhpSecurity\Escaping\Escaper;
use voku\PhpSecurity\Sanitization\HtmlSanitizer;
use voku\PhpSecurity\Sanitization\SanitizationFailed;

$sanitizer = new HtmlSanitizer();

try {
    $html = $sanitizer->sanitize($comment)->value;
} catch (SanitizationFailed) {
    $html = Escaper::html($comment);
}

echo '<div class="comment">' . $html . '</div>';
```

It needs PHP 8.4 or newer and the extension `dom`; otherwise the constructor throws a `LogicException`, see `HtmlSanitizer::isSupported()`.

It parses the text with the HTML5 parser of PHP, keeps only allowed tags and attributes, and writes new HTML from the result. So a
broken text cannot change the rest of the page: all tags are closed and all values are quoted.

```php
$sanitizer = new HtmlSanitizer(
    allowedTags: [...HtmlSanitizer::DEFAULT_TAGS, 'span' => ['class'], 'code' => ['class']],
    globalAttributes: ['lang', 'title'],
    urls: new UrlAllowlist(['https'], allowRelative: false),
);
```

- The content of other tags is kept, e.g. `<foo>text</foo>` becomes `text`. Scripts, styles, frames, SVG, MathML and templates are removed
  with their content; these tags and event handlers, `style`, `srcdoc` and `srcset` cannot be allowed.
- `class`, `id`, `name` and `data-*` are not allowed by default. They run no code by themselves, but scripts and styles of your page can use them:
  some libraries show a `data-*` value as HTML. Allow only names which your page does not use in this way.
- Images are allowed by default. They load from any host, so the host sees the readers, and a relative URL calls your own
  application. Remove `img` from the list if you do not want this.
- Insert the result only between tags, e.g. in a `div`. It is not safe in an attribute, in `<script>` or in `<style>`.
- `wasModified` does not mean that there was an attack: it is also true if only the notation changed, e.g. from `<BR>` to `<br>`.
- `SanitizationFailed` is thrown for texts above 100,000 bytes (`maxBytes`) and for texts which can need more than about 100 MB in the parser
  (`maxMemory`). A few KB of open formatting tags are enough for that, and PHP would stop at its `memory_limit`. If you raise
  the limits, do it only for trusted authors.

## Which one: HtmlSanitizer or XssSanitizer?

|                     | `HtmlSanitizer`                         | `XssSanitizer` ([voku/anti-xss](https://github.com/voku/anti-xss)) |
|---------------------|-----------------------------------------|--------------------------------------------------------------------|
| Works with          | HTML5 parser and a list of allowed tags | patterns for known attacks                                         |
| Keeps               | only what you allow                     | everything which is not known as an attack                         |
| Broken HTML         | is repaired                             | stays broken; a quoted value can become HTML                       |
| Detects attacks     | no                                      | yes, `isXssFound()`                                                |
| PHP                 | 8.4 or newer                            | 8.3 or newer                                                       |

For HTML from users, prefer the `HtmlSanitizer`. Send a [Content-Security-Policy](components.md) as a second line of defense.
