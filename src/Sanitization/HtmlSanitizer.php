<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Sanitization;

use voku\PhpSecurity\Escaping\UrlAllowlist;

/**
 * Keeps only allowed tags and attributes of untrusted HTML, e.g. from a rich text editor.
 *
 * The HTML is parsed with the HTML5 parser of PHP, like in a browser, and a new HTML text is written from the result. So nothing of the
 * original notation is left: all tags are closed, all values are quoted and all other text is escaped.
 *
 * The result is only for the content of an element such as "div". Use the Escaper for all other places.
 */
final readonly class HtmlSanitizer
{
    public const array DEFAULT_TAGS = [
        'a'          => ['href'],
        'abbr'       => [],
        'b'          => [],
        'blockquote' => ['cite'],
        'br'         => [],
        'caption'    => [],
        'cite'       => [],
        'code'       => [],
        'dd'         => [],
        'del'        => ['cite', 'datetime'],
        'div'        => [],
        'dl'         => [],
        'dt'         => [],
        'em'         => [],
        'figcaption' => [],
        'figure'     => [],
        'h1'         => [],
        'h2'         => [],
        'h3'         => [],
        'h4'         => [],
        'h5'         => [],
        'h6'         => [],
        'hr'         => [],
        'i'          => [],
        'img'        => ['src', 'alt', 'width', 'height'],
        'ins'        => ['cite', 'datetime'],
        'kbd'        => [],
        'li'         => ['value'],
        'mark'       => [],
        'ol'         => ['start', 'reversed'],
        'p'          => [],
        'pre'        => [],
        'q'          => ['cite'],
        's'          => [],
        'samp'       => [],
        'small'      => [],
        'span'       => [],
        'strong'     => [],
        'sub'        => [],
        'sup'        => [],
        'table'      => [],
        'tbody'      => [],
        'td'         => ['colspan', 'rowspan'],
        'tfoot'      => [],
        'th'         => ['colspan', 'rowspan', 'scope'],
        'thead'      => [],
        'time'       => ['datetime'],
        'tr'         => [],
        'u'          => [],
        'ul'         => [],
        'var'        => [],
    ];

    public const array DEFAULT_GLOBAL_ATTRIBUTES = ['dir', 'lang', 'title'];

    private const string HTML_NAMESPACE = 'http://www.w3.org/1999/xhtml';

    /** Removed together with the content, because the content is no text for the reader. The content of all other tags is kept. */
    private const array TAGS_WITHOUT_TEXT = [
        'applet', 'embed', 'iframe', 'math', 'noembed', 'noframes', 'noscript', 'object', 'script', 'style', 'svg', 'template',
    ];

    /** Browsers read the content of these tags in another way, or they change the page. */
    private const array FORBIDDEN_TAGS = [
        ...self::TAGS_WITHOUT_TEXT,
        'base', 'body', 'frame', 'frameset', 'head', 'html', 'link', 'meta', 'plaintext', 'textarea', 'title', 'xmp',
    ];

    private const array VOID_TAGS = ['area', 'br', 'col', 'hr', 'img', 'input', 'source', 'track', 'wbr'];

    private const array URL_ATTRIBUTES = ['cite', 'href', 'poster', 'src'];

    /** With a URL or code, which is not checked here. */
    private const array FORBIDDEN_ATTRIBUTES = [
        'action', 'archive', 'attributionsrc', 'background', 'classid', 'code', 'codebase', 'data', 'dynsrc', 'formaction', 'icon',
        'imagesrcset', 'is', 'longdesc', 'lowsrc', 'manifest', 'ping', 'profile', 'srcdoc', 'srcset', 'style', 'usemap', 'xmlns',
    ];

    /** @var array<string, array<string, true>> */
    private array $attributesByTag;

    /**
     * @param array<string, list<string>> $allowedTags      tag => its attributes, e.g. [...HtmlSanitizer::DEFAULT_TAGS, 'span' => ['class']]
     * @param list<string>                $globalAttributes attributes of all allowed tags
     * @param UrlAllowlist                $urls             for "href", "src", "cite" and "poster"
     * @param int                         $maxBytes         longer texts are rejected; the time for hostile input grows with the square of it
     * @param int                         $maxMemory        estimated bytes; texts which can need more memory in the parser are rejected
     *
     * @throws \LogicException           without PHP 8.4 and the extension "dom"
     * @throws \InvalidArgumentException for tags and attributes which cannot be allowed
     */
    public function __construct(
        array $allowedTags = self::DEFAULT_TAGS,
        array $globalAttributes = self::DEFAULT_GLOBAL_ATTRIBUTES,
        private UrlAllowlist $urls = new UrlAllowlist(),
        private int $maxBytes = 100_000,
        private int $maxMemory = 100_000_000,
    ) {
        if (!self::isSupported()) {
            throw new \LogicException('The HtmlSanitizer needs PHP 8.4 or newer and the extension "dom".');
        }
        if ($maxBytes < 1 || $maxMemory < 1) {
            throw new \InvalidArgumentException('The limits must be positive.');
        }

        $attributesByTag = [];
        foreach ($allowedTags as $tag => $attributes) {
            if (\preg_match('/^[a-z][a-z0-9-]*$/D', $tag) !== 1 || \in_array($tag, self::FORBIDDEN_TAGS, true)) {
                throw new \InvalidArgumentException(\sprintf('The tag "%s" cannot be allowed.', $tag));
            }

            $attributesByTag[$tag] = [];
            foreach ([...$globalAttributes, ...$attributes] as $attribute) {
                if (
                    \preg_match('/^(?!on)[a-z][a-z0-9-]*$/D', $attribute) !== 1
                    || \in_array($attribute, self::FORBIDDEN_ATTRIBUTES, true)
                ) {
                    throw new \InvalidArgumentException(\sprintf('The attribute "%s" cannot be allowed.', $attribute));
                }
                $attributesByTag[$tag][$attribute] = true;
            }
        }
        $this->attributesByTag = $attributesByTag;
    }

    public static function isSupported(): bool
    {
        return \class_exists(\Dom\HTMLDocument::class);
    }

    /**
     * "wasModified" is also true if only the notation changed, e.g. from "&" to "&amp;".
     *
     * @throws SanitizationFailed if the text is longer or more complex than allowed
     */
    public function sanitize(string $html): SanitizationResult
    {
        if (\strlen($html) > $this->maxBytes) {
            throw new SanitizationFailed(\sprintf('The HTML is longer than %d bytes.', $this->maxBytes));
        }
        HtmlMemoryEstimate::assertBelow($html, $this->maxMemory);

        // "body" is open here, so the text cannot start another document or a frameset
        $document = \Dom\HTMLDocument::createFromString(
            '<!DOCTYPE html><html><head></head><body>' . $html,
            \LIBXML_NOERROR,
            'UTF-8',
        );
        if ($document->body === null) {
            throw new SanitizationFailed('The HTML could not be parsed.');
        }

        $clean = $this->write($document->body);

        return new SanitizationResult($clean, $clean !== $html);
    }

    /**
     * Without recursion, because the nesting depth is not limited.
     */
    private function write(\Dom\Element $root): string
    {
        $html = '';
        $node = $root->firstChild;
        while ($node !== null) {
            if ($node instanceof \Dom\Text) {
                $html .= self::escape($node->data, \ENT_NOQUOTES);
            } elseif (
                $node instanceof \Dom\Element
                && $node->namespaceURI === self::HTML_NAMESPACE
                && !\in_array($node->localName, self::TAGS_WITHOUT_TEXT, true)
            ) {
                $html .= $this->startTag($node);
                if ($node->firstChild !== null) {
                    $node = $node->firstChild;

                    continue;
                }
                $html .= $this->endTag($node);
            }

            while ($node->nextSibling === null) {
                $node = $node->parentNode;
                if (!$node instanceof \Dom\Element || $node === $root) {
                    return $html;
                }
                $html .= $this->endTag($node);
            }
            $node = $node->nextSibling;
        }

        return $html;
    }

    private function startTag(\Dom\Element $element): string
    {
        $tag = $element->localName;
        if (!isset($this->attributesByTag[$tag])) {
            return '';
        }

        $html = '<' . $tag;
        foreach ($element->attributes as $attribute) {
            $name = $attribute->name;
            if (
                isset($this->attributesByTag[$tag][$name])
                && (!\in_array($name, self::URL_ATTRIBUTES, true) || $this->urls->allows($attribute->value))
            ) {
                $html .= ' ' . $name . '="' . self::escape($attribute->value, \ENT_COMPAT) . '"';
            }
        }

        // the parser removes one line break at the start of "pre"
        $isPreWithLineBreak = $tag === 'pre' && $element->firstChild instanceof \Dom\Text && \str_starts_with($element->firstChild->data, "\n");

        return $html . '>' . ($isPreWithLineBreak ? "\n" : '');
    }

    private function endTag(\Dom\Element $element): string
    {
        $tag = $element->localName;

        return isset($this->attributesByTag[$tag]) && !\in_array($tag, self::VOID_TAGS, true) ? '</' . $tag . '>' : '';
    }

    private static function escape(string $text, int $quotes): string
    {
        return \str_replace("\r", '&#13;', \htmlspecialchars($text, $quotes | \ENT_SUBSTITUTE, 'UTF-8'));
    }
}
