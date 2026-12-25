<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Escaping;

/**
 * Checks the scheme of a URL for a link or an image, in the way in which browsers read it.
 *
 * It does not check the host: "https://example.com" and "//example.com" are allowed together with "https".
 */
final readonly class UrlAllowlist
{
    /** @var list<string> */
    private array $schemes;

    /**
     * @param list<string> $schemes       allowed schemes, without ":"
     * @param bool         $allowRelative allow URLs without a scheme and host, e.g. "/path", "?page=2" and "#top"
     *
     * @throws \InvalidArgumentException for schemes which run code or contain a document
     */
    public function __construct(
        array $schemes = ['http', 'https', 'mailto', 'tel'],
        private bool $allowRelative = true,
    ) {
        foreach ($schemes as $scheme) {
            if (\preg_match('/^[a-z][a-z0-9+.-]*$/D', $scheme) !== 1) {
                throw new \InvalidArgumentException('A scheme must be lowercase and without ":", e.g. "https".');
            }
            if (\in_array($scheme, ['javascript', 'vbscript', 'data', 'blob', 'filesystem'], true)) {
                throw new \InvalidArgumentException(\sprintf('The scheme "%s" cannot be allowed.', $scheme));
            }
        }

        $this->schemes = $schemes;
    }

    public function allows(string $url): bool
    {
        // browsers ignore spaces and control characters at both ends, and line breaks and tabs everywhere, e.g. "java\nscript:"
        $url = \str_replace(["\t", "\n", "\r"], '', \trim($url, "\0..\x20"));

        $beforePath = \substr($url, 0, \strcspn($url, '/\\?#'));
        $colon = \strpos($beforePath, ':');
        if ($colon !== false) {
            return \in_array(\strtolower(\substr($beforePath, 0, $colon)), $this->schemes, true);
        }

        // "//host", also with "\", has the scheme of the page, which can be both
        if (\strspn($url, '/\\') >= 2) {
            return \in_array('https', $this->schemes, true) && \in_array('http', $this->schemes, true);
        }

        return $this->allowRelative;
    }
}
