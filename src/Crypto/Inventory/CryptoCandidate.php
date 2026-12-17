<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Crypto\Inventory;

/**
 * A place to read, never a finding: the code around it decides what the use is, or whether it is a use at all.
 *
 * `term` is only the text that matched (for example "RS256" or "firebase/php-jwt"), never the rest of the line.
 */
final readonly class CryptoCandidate
{
    public function __construct(
        /** Path relative to the scanned directory, with "/" separators. */
        public string $file,
        /** 1-based line, or null for whole-file and Composer candidates. */
        public ?int $line,
        public string $pattern,
        public string $family,
        public string $term,
        public string $hint,
        /** The path looks like tests, fixtures or examples: usually not a production use. */
        public bool $testOrExample = false,
        public ?string $library = null,
        public ?string $version = null,
    ) {
    }

    /**
     * @return array{file: string, line: int|null, pattern: string, family: string, term: string, hint: string, test_or_example: bool, library?: string, version?: string}
     */
    public function toArray(): array
    {
        $data = [
            'file' => $this->file,
            'line' => $this->line,
            'pattern' => $this->pattern,
            'family' => $this->family,
            'term' => $this->term,
            'hint' => $this->hint,
            'test_or_example' => $this->testOrExample,
        ];
        if ($this->library !== null) {
            $data['library'] = $this->library;
        }
        if ($this->version !== null) {
            $data['version'] = $this->version;
        }

        return $data;
    }
}
