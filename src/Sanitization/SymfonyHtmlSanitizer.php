<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Sanitization;

use Symfony\Component\HtmlSanitizer\HtmlSanitizer as Sanitizer;
use Symfony\Component\HtmlSanitizer\HtmlSanitizerConfig;

/**
 * Keeps only allowed tags and attributes, with symfony/html-sanitizer. This is for HTML from anybody, e.g. for comments.
 *
 * Symfony cuts long texts and returns an empty string for malformed UTF-8. This class throws instead, so no text is lost unnoticed.
 *
 * The result is only for the content of an element such as "div". Use the Escaper for all other places in a page.
 */
final readonly class SymfonyHtmlSanitizer
{
    private Sanitizer $sanitizer;

    private int $maxBytes;

    /**
     * @param HtmlSanitizerConfig|null $config default: all tags and attributes which Symfony lists as safe, with relative URLs
     *
     * @throws \LogicException without the package symfony/html-sanitizer
     */
    public function __construct(?HtmlSanitizerConfig $config = null)
    {
        if (!\class_exists(Sanitizer::class)) {
            throw new \LogicException('The SymfonyHtmlSanitizer needs the package "symfony/html-sanitizer".');
        }

        $config ??= (new HtmlSanitizerConfig())
            ->allowSafeElements()
            ->allowRelativeLinks()
            ->allowRelativeMedias()
            ->withMaxInputLength(100_000);

        $this->sanitizer = new Sanitizer($config);
        $this->maxBytes = $config->getMaxInputLength();
    }

    /**
     * "wasModified" is also true if only the notation changed, e.g. from "&" to "&amp;".
     *
     * @throws SanitizationFailed if the HTML is too long or not valid UTF-8
     */
    public function sanitize(string $html): SanitizationResult
    {
        if ($this->maxBytes >= 0 && \strlen($html) > $this->maxBytes) {
            throw new SanitizationFailed(\sprintf('The HTML is longer than %d bytes.', $this->maxBytes));
        }
        if (\preg_match('//u', $html) !== 1) {
            throw new SanitizationFailed('The HTML is not valid UTF-8.');
        }

        $clean = $this->sanitizer->sanitize($html);

        return new SanitizationResult($clean, $clean !== $html);
    }
}
