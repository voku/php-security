<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Upload;

final readonly class ScanResult
{
    /**
     * @param non-empty-string|null $signature name of the detected malware, null if nothing was found
     */
    private function __construct(
        public ?string $signature,
    ) {
    }

    public static function clean(): self
    {
        return new self(null);
    }

    /**
     * @param non-empty-string $signature
     */
    public static function infected(string $signature): self
    {
        return new self($signature);
    }

    public function isInfected(): bool
    {
        return $this->signature !== null;
    }
}
