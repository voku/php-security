<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Detection;

/**
 * Skips rules for specific fields, e.g. SQL-001 for a "search" field of a SQL documentation page.
 */
final readonly class Exclusion
{
    /**
     * @param list<string>           $segments
     * @param list<non-empty-string> $ruleIds  empty = all rules
     */
    private function __construct(
        private array $segments,
        private array $ruleIds,
        private ?InputSource $source,
        private bool $matchFieldName = false,
        private bool $exceptHeaders = false,
    ) {
    }

    /**
     * Skips all rules for every header besides the given ones, e.g. for the headers which no code of the application reads.
     * Unlike the other exclusions, it also skips the names of these headers.
     *
     * @param list<string> $names e.g. ['User-Agent', 'Referer']
     */
    public static function headersExcept(array $names): self
    {
        return new self(\array_map(\strtolower(...), $names), [], InputSource::Header, exceptHeaders: true);
    }

    /**
     * Excludes a value by its exact field name at any depth, without excluding its children or keys.
     * In a list, the client chooses the names ("ids[comment]"): prefer {@see field()} if you know the path.
     *
     * @param list<non-empty-string> $ruleIds
     */
    public static function fieldName(string $name, array $ruleIds = [], ?InputSource $source = null): self
    {
        if ($name === '') {
            throw new \InvalidArgumentException('The field name must not be empty.');
        }

        return new self([$name], $ruleIds, $source, true);
    }

    /**
     * @param string                 $path    dot separated: "comment", "items.*.html" ("*" = one level, trailing "**" = everything below)
     * @param list<non-empty-string> $ruleIds empty = all rules
     */
    public static function field(string $path, array $ruleIds = [], ?InputSource $source = null): self
    {
        if ($path === '') {
            throw new \InvalidArgumentException('The field path must not be empty.');
        }

        return new self(\explode('.', $path), $ruleIds, $source);
    }

    /**
     * @param list<non-empty-string> $ruleIds
     */
    public static function rules(array $ruleIds, ?InputSource $source = null): self
    {
        if ($ruleIds === []) {
            throw new \InvalidArgumentException('At least one rule ID is needed.');
        }

        return new self(['**'], $ruleIds, $source);
    }

    /**
     * Keys are only skipped by {@see rules()}: they are chosen by the client, not by your form.
     */
    public function applies(string $ruleId, InputLocation $location): bool
    {
        if ($this->source !== null && $this->source !== $location->source) {
            return false;
        }

        if ($this->ruleIds !== [] && !\in_array($ruleId, $this->ruleIds, true)) {
            return false;
        }

        if ($this->exceptHeaders) {
            return !\in_array(\strtolower((string) ($location->path[0] ?? '')), $this->segments, true);
        }

        if ($this->matchFieldName) {
            return !$location->isKey && $location->path !== []
                && $location->path[\count($location->path) - 1] === $this->segments[0];
        }

        if ($this->segments === ['**']) {
            return true;
        }

        return !$location->isKey && $this->matchesPath($location->path);
    }

    /**
     * @param list<int|string> $path
     */
    private function matchesPath(array $path): bool
    {
        foreach ($this->segments as $i => $segment) {
            if ($segment === '**') {
                return true;
            }
            if (!\array_key_exists($i, $path)) {
                return false;
            }
            // compare segment by segment, so that a key "a.b" cannot pretend to be a path
            if ($segment !== '*' && $segment !== (string) $path[$i]) {
                return false;
            }
        }

        return \count($this->segments) === \count($path);
    }
}
