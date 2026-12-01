<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Output;

/**
 * Opens the file for every line, so logrotate does not need to signal PHP.
 */
final readonly class FileLineWriter implements LineWriter
{
    /**
     * @param string $path absolute path of a file which is only used for this one log
     */
    public function __construct(private string $path)
    {
        if (!\str_starts_with($path, '/') || \str_contains($path, "\0")) {
            throw new \InvalidArgumentException('The log path must be absolute.');
        }
    }

    #[\Override]
    public function write(string $line): void
    {
        if (\strpbrk($line, "\r\n") !== false) {
            throw new \InvalidArgumentException('A log line must not contain line breaks.');
        }

        if (\is_link($this->path)) {
            throw new WriteFailed('The log file is a symlink.');
        }

        // the result is checked, the warning would only be noise in the response
        $handle = @\fopen($this->path, 'ab');
        if ($handle === false) {
            throw new WriteFailed('The log file could not be opened.');
        }

        try {
            if (!\flock($handle, \LOCK_EX)) {
                throw new WriteFailed('The log file could not be locked.');
            }

            $data = $line . "\n";
            if (\fwrite($handle, $data) !== \strlen($data) || !\fflush($handle)) {
                throw new WriteFailed('The log line could not be written.');
            }
        } finally {
            \fclose($handle);
        }
    }
}
