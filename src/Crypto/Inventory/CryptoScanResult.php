<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Crypto\Inventory;

final readonly class CryptoScanResult
{
    /**
     * @param list<CryptoCandidate> $candidates
     */
    public function __construct(
        public array $candidates,
        public int $filesScanned,
    ) {
    }

    /**
     * @return list<CryptoCandidate>
     */
    public function byPattern(string $pattern): array
    {
        return \array_values(\array_filter($this->candidates, static fn (CryptoCandidate $c): bool => $c->pattern === $pattern));
    }

    /**
     * @return list<CryptoCandidate>
     */
    public function inFile(string $file): array
    {
        return \array_values(\array_filter($this->candidates, static fn (CryptoCandidate $c): bool => $c->file === $file));
    }

    /**
     * For `json_encode()`. Treat the output as confidential: it maps where a codebase uses cryptography.
     *
     * @return array{files_scanned: int, candidates: list<array<string, mixed>>}
     */
    public function toArray(): array
    {
        return [
            'files_scanned' => $this->filesScanned,
            'candidates' => \array_map(static fn (CryptoCandidate $c): array => $c->toArray(), $this->candidates),
        ];
    }
}
