<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Sanitization;

/**
 * Estimates how much memory an HTML5 parser needs for a text, before the text is parsed.
 *
 * The parser opens formatting tags such as "b" again in every following block until they are closed, with all of their
 * attributes. So 5 KB can become hundreds of thousands of elements, and PHP stops with a fatal error at its memory limit.
 *
 * This does not parse the text: tags in comments and values are counted, too, so the result can be too high.
 *
 * @internal
 */
final class HtmlMemoryEstimate
{
    private const int BYTES_PER_ELEMENT = 500;

    private const int BYTES_PER_ATTRIBUTE = 300;

    /** For the copies of a value in the parser, in the document and in the result */
    private const int COPIES_PER_BYTE = 3;

    private const string FORMATTING_TAGS = 'b|big|code|em|font|i|nobr|s|small|strike|strong|tt|u';

    private const string ATTRIBUTE = '[^\t\n\f\r />][^\t\n\f\r />=]*+(?:[\t\n\f\r ]*+=[\t\n\f\r ]*+(?:"[^"]*+"|\'[^\']*+\'|[^\t\n\f\r >"\'][^\t\n\f\r >]*+)?+)?+';

    /**
     * @throws SanitizationFailed if the text needs more memory, or if this cannot be checked
     */
    public static function assertBelow(string $html, int $maxBytes): void
    {
        // every tag which can close other elements, without closing the formatting tags in them
        $closingTags = self::count('~<(?!(?:b|big|br|code|em|font|i|img|s|small|span|strike|strong|tt|u)[\t\n\f\r />])/?[a-z]~i', $html);
        $memory = \substr_count($html, '<') * self::BYTES_PER_ELEMENT;

        \preg_match_all('~<(?:a|' . self::FORMATTING_TAGS . ')(?=[\t\n\f\r />])~i', $html, $starts, \PREG_OFFSET_CAPTURE);
        self::assertNoPatternError();

        $linkMemory = 0;
        $scannedBytes = 0;
        $seen = [];
        foreach ($starts[0] as [$start, $offset]) {
            $isTag = \preg_match('~\G' . $start . '(?:[\t\n\f\r /]++|' . self::ATTRIBUTE . ')*+>~', $html, $match, 0, $offset);
            self::assertNoPatternError();

            $tag = $isTag === 1 ? $match[0] : '';
            $scannedBytes += $isTag === 1 ? \strlen($tag) : \strlen($html) - $offset;

            // "<b>text</b>" is closed, so it is not opened again
            $end = $offset + \strlen($tag);
            $end += \strcspn($html, '<>', $end);
            $isClosed = \substr_compare($html, '</' . \substr($start, 1) . '>', $end, \strlen($start) + 2, true) === 0;

            // only the last three of identical tags are opened again
            $seen[$tag] = ($seen[$tag] ?? 0) + ($isClosed ? 0 : 1);
            if ($tag !== '' && !$isClosed && $seen[$tag] <= 3) {
                $tagMemory = $closingTags * (
                    self::BYTES_PER_ELEMENT
                    + self::BYTES_PER_ATTRIBUTE * self::count('~' . self::ATTRIBUTE . '~', \substr($tag, \strlen($start), -1))
                    + self::COPIES_PER_BYTE * \strlen($tag)
                );
                if (\strcasecmp($start, '<a') === 0) {
                    // a link closes the previous one, so only one can be opened again
                    $memory += \max(0, $tagMemory - $linkMemory);
                    $linkMemory = \max($linkMemory, $tagMemory);
                } else {
                    $memory += $tagMemory;
                }
            }

            // the second check is for the runtime: every tag can be read up to the end of the text
            if ($memory > $maxBytes || $scannedBytes > 20 * \strlen($html)) {
                break;
            }
        }

        if ($memory > $maxBytes || $scannedBytes > 20 * \strlen($html)) {
            throw new SanitizationFailed(\sprintf('The parser can need more than %d bytes of memory for the HTML.', $maxBytes));
        }
    }

    private static function count(string $pattern, string $text): int
    {
        $count = \preg_match_all($pattern, $text);
        self::assertNoPatternError();

        return (int) $count;
    }

    private static function assertNoPatternError(): void
    {
        if (\preg_last_error() !== \PREG_NO_ERROR) {
            throw new SanitizationFailed('The HTML could not be checked: ' . \preg_last_error_msg());
        }
    }
}
