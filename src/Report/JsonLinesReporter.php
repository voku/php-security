<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Report;

use voku\PhpSecurity\Output\LineWriter;

/**
 * One JSON object per line, the format log shippers like Filebeat, Fluent Bit, Vector or Promtail read.
 */
final readonly class JsonLinesReporter implements Reporter
{
    /** @var (\Closure(SecurityReport): array<string, mixed>)|null */
    private ?\Closure $mapper;

    /**
     * @param (\Closure(SecurityReport): array<string, mixed>)|null $mapper for other schemas, e.g. ECS or OCSF
     */
    public function __construct(private LineWriter $writer, ?\Closure $mapper = null)
    {
        $this->mapper = $mapper;
    }

    /**
     * @throws \JsonException
     * @throws \voku\PhpSecurity\Output\WriteFailed
     */
    #[\Override]
    public function report(SecurityReport $report): void
    {
        // the default flags escape everything besides ASCII, so there are no line breaks of any kind
        $this->writer->write(\json_encode(
            $this->mapper === null ? $report : ($this->mapper)($report),
            \JSON_THROW_ON_ERROR | \JSON_INVALID_UTF8_SUBSTITUTE | \JSON_UNESCAPED_SLASHES,
        ));
    }
}
