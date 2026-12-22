<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Tests\Unit;

/**
 * One file on a disk which is full after $space bytes.
 */
final class FullDiskStream
{
    public static string $content = '';

    public static int $space = 0;

    /** @var list<string> */
    public static array $history = [];

    /** @var resource|null */
    public $context;

    private int $position = 0;

    public function stream_open(): bool
    {
        self::$history = [];

        return true;
    }

    public function stream_write(string $data): int
    {
        $data = \substr($data, 0, \max(0, self::$space - $this->position));
        self::$content = \substr_replace(self::$content, $data, $this->position, \strlen($data));
        $this->position += \strlen($data);
        self::$history[] = self::$content;

        return \strlen($data);
    }

    public function stream_truncate(int $size): bool
    {
        self::$content = \substr(self::$content, 0, $size);
        self::$history[] = self::$content;

        return true;
    }

    public function stream_seek(int $offset): bool
    {
        $this->position = $offset;

        return true;
    }

    public function stream_tell(): int
    {
        return $this->position;
    }

    public function stream_read(int $length): string
    {
        $data = \substr(self::$content, $this->position, $length);
        $this->position += \strlen($data);

        return $data;
    }

    public function stream_eof(): bool
    {
        return $this->position >= \strlen(self::$content);
    }

    public function stream_flush(): bool
    {
        return true;
    }
}
