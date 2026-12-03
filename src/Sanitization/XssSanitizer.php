<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Sanitization;

use ItpContext\Attribute\Rule as ArchitectureRule;
use voku\helper\AntiXSS;
use voku\PhpSecurity\Architecture\ArchitectureRules;

/**
 * Unified XSS sanitizer and detector powered by voku/anti-xss.
 *
 * Sanitization does not replace contextual output encoding.
 */
#[ArchitectureRule(ArchitectureRules::SanitizationIsNotOutputEncoding)]
final class XssSanitizer
{
    /** @var \Closure(): AntiXSS */
    private \Closure $antiXssFactory;

    /**
     * @var list<string>
     */
    private array $allowedEvilAttributes;

    private ?AntiXSS $lastInstance = null;

    /**
     * @param list<string>|(\Closure(): AntiXSS)|null $allowedEvilAttributesOrFactory evil attributes to allow (e.g. ['style']) or custom factory
     * @param (\Closure(): AntiXSS)|null              $antiXssFactory                 optional factory returning configured AntiXSS
     */
    public function __construct(
        array|\Closure|null $allowedEvilAttributesOrFactory = [],
        ?\Closure $antiXssFactory = null,
    ) {
        if ($allowedEvilAttributesOrFactory instanceof \Closure) {
            $this->antiXssFactory = $allowedEvilAttributesOrFactory;
            $this->allowedEvilAttributes = [];
        } else {
            $this->allowedEvilAttributes = $allowedEvilAttributesOrFactory ?? [];
            $this->antiXssFactory = $antiXssFactory ?? static fn (): AntiXSS => new AntiXSS();
        }
    }

    /**
     * Modern API returning a typed SanitizationResult.
     */
    public function sanitize(string $html): SanitizationResult
    {
        $instance = $this->getAntiXss();
        $this->lastInstance = $instance;

        $clean = $instance->xss_clean($html);

        return new SanitizationResult($clean, $clean !== $html);
    }

    /**
     * Cleans XSS from string or recursive array of strings.
     *
     * @param string|array<string> $str
     *
     * @return ($str is string ? string : array<string>)
     */
    public function xss_clean(string|array $str): string|array
    {
        $instance = $this->getAntiXss();
        $this->lastInstance = $instance;

        /** @var ($str is string ? string : array<string>) $result */
        $result = $instance->xss_clean($str);

        return $result;
    }

    /**
     * Returns true if XSS was detected during the last xss_clean or sanitize call.
     */
    public function isXssFound(): bool
    {
        return $this->lastInstance !== null && (bool) $this->lastInstance->isXssFound();
    }

    /**
     * Remove evil attributes from the blocklist (e.g. allow 'style').
     *
     * @param list<string> $attributes
     */
    public function removeEvilAttributes(array $attributes): self
    {
        $this->allowedEvilAttributes = \array_values(\array_unique([...$this->allowedEvilAttributes, ...$attributes]));

        return $this;
    }

    /**
     * Returns a fresh configured AntiXSS instance.
     */
    public function getAntiXss(): AntiXSS
    {
        $instance = ($this->antiXssFactory)();
        if ($this->allowedEvilAttributes !== []) {
            $instance->removeEvilAttributes($this->allowedEvilAttributes);
        }

        return $instance;
    }

}
