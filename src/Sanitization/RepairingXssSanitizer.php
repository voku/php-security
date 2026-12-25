<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Sanitization;

use voku\helper\HtmlDomParser;

/**
 * Removes known attacks with voku/anti-xss and then repairs the HTML with voku/simple_html_dom: open tags are closed and values are
 * quoted, so the result cannot break the rest of the page.
 *
 * Everything which is not known as an attack is kept. So this is for input which you trust a bit, e.g. from your own editors. For HTML from
 * anybody, use a list of allowed tags, see SymfonyHtmlSanitizer.
 *
 * The result is only for the content of an element such as "div". Use the Escaper for all other places in a page.
 */
final readonly class RepairingXssSanitizer
{
    private const int MAX_REPAIRS = 5;

    /**
     * Keeps simple_html_dom from removing every "</p>" if the HTML starts with text.
     */
    private const string PREFIX = '<br>';

    /**
     * @throws \LogicException without the package voku/simple_html_dom
     */
    public function __construct(private XssSanitizer $xssSanitizer = new XssSanitizer())
    {
        if (!\class_exists(HtmlDomParser::class)) {
            throw new \LogicException('The RepairingXssSanitizer needs the package "voku/simple_html_dom".');
        }
    }

    /**
     * "wasModified" is also true if only the notation changed, e.g. from "<p>text" to "<p>text</p>".
     *
     * @throws SanitizationFailed if there is no safe result
     */
    public function sanitize(string $html): SanitizationResult
    {
        // The repair changes the text, and this can bring an attack back. So anti-xss must have the last word: the result is only used
        // if anti-xss changes nothing in the repaired HTML. The second repair is needed because libxml can write attributes such as
        // "=title" which are read in another way the next time.
        $clean = $this->xssSanitizer->sanitize($html)->value;
        for ($repairs = 0; $repairs < self::MAX_REPAIRS; ++$repairs) {
            $repaired = $this->repair($clean);
            $clean = $this->xssSanitizer->sanitize($repaired)->value;
            if ($clean === $repaired && $this->repair($clean) === $clean) {
                return new SanitizationResult($clean, $clean !== $html);
            }
        }

        throw new SanitizationFailed('The HTML still changes after the repair.');
    }

    private function repair(string $html): string
    {
        if (\trim($html) === '') {
            return $html;
        }

        $repaired = HtmlDomParser::str_get_html(self::PREFIX . $html)->html();
        if (!\str_starts_with($repaired, self::PREFIX)) {
            throw new SanitizationFailed('The HTML could not be repaired.');
        }

        return \substr($repaired, \strlen(self::PREFIX));
    }
}
