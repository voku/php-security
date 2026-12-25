<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Escaping;

/**
 * Escapes untrusted text for one place in a page. Every place needs its own method.
 *
 * There is no method for CSS, for the names of tags and attributes, or for JavaScript code: do not put untrusted text there,
 * choose from a list of known values instead.
 */
final class Escaper
{
    /**
     * For text between tags and for quoted attribute values: `<p><?= Escaper::html($text) ?></p>`
     *
     * Bytes which are not valid UTF-8 are replaced with U+FFFD.
     */
    public static function html(string $text): string
    {
        return \htmlspecialchars($text, \ENT_QUOTES | \ENT_SUBSTITUTE, 'UTF-8');
    }

    /**
     * For attribute values: `<p title="<?= Escaper::attribute($text) ?>">`
     *
     * Like html(), and a forgotten quote does not add another attribute. An empty value still needs the quotes.
     * Not for attributes with a URL, see url(), and not for "style", "srcdoc" and event handlers such as "onclick".
     */
    public static function attribute(string $text): string
    {
        return \strtr(self::html($text), [
            "\t" => '&#9;',
            "\n" => '&#10;',
            "\f" => '&#12;',
            "\r" => '&#13;',
            ' '  => '&#32;',
            '/'  => '&#47;',
            '='  => '&#61;',
            '`'  => '&#96;',
        ]);
    }

    /**
     * For a complete URL in the "href" of a link or the "src" of an image: `<a href="<?= Escaper::url($url) ?>">`
     *
     * Returns an empty string if the URL is not allowed, e.g. "javascript:". Not for scripts, frames and stylesheets: they need a
     * list of known URLs. Use rawurlencode() for one value inside of a URL.
     */
    public static function url(string $url, UrlAllowlist $allowlist = new UrlAllowlist()): string
    {
        return $allowlist->allows($url) ? self::attribute($url) : '';
    }

    /**
     * For data inside of a script element, as JSON: `<script>const user = <?= Escaper::js($user) ?>;</script>`
     *
     * This contains the quotes of a string, so do not add your own. In an attribute, use attribute(js($data)).
     *
     * @throws \JsonException for data which cannot be encoded, e.g. a resource
     */
    public static function js(mixed $data): string
    {
        return \json_encode(
            $data,
            \JSON_HEX_TAG | \JSON_HEX_AMP | \JSON_HEX_APOS | \JSON_HEX_QUOT | \JSON_INVALID_UTF8_SUBSTITUTE | \JSON_THROW_ON_ERROR,
        );
    }
}
