<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Output;

/**
 * Must write the line as it is. A formatter which adds a prefix or suffix (like Monolog's default one)
 * breaks whatever parses the log.
 */
interface LineWriter
{
    /**
     * @throws WriteFailed
     */
    public function write(string $line): void;
}
