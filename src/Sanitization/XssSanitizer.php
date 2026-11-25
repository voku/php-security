<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Sanitization;

use voku\helper\AntiXSS;

/**
 * Explicit clean-up of user provided HTML via voku/anti-xss.
 *
 * Not a replacement for contextual output encoding.
 */
final readonly class XssSanitizer
{
    /** @var \Closure(): AntiXSS */
    private \Closure $antiXssFactory;

    /**
     * @param (\Closure(): AntiXSS)|null $antiXssFactory must return a new, configured instance per call
     */
    public function __construct(?\Closure $antiXssFactory = null)
    {
        $this->antiXssFactory = $antiXssFactory ?? static fn (): AntiXSS => new AntiXSS();
    }

    public function sanitize(string $html): SanitizationResult
    {
        // fresh instance: AntiXSS keeps its "found" flag as state
        $clean = ($this->antiXssFactory)()->xss_clean($html);

        return new SanitizationResult($clean, $clean !== $html);
    }
}
