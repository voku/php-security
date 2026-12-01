<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Detection;

final readonly class InputLocation
{
    private const int MAX_LOG_SEGMENTS = 8;

    private const int MAX_LOG_SEGMENT_LENGTH = 40;

    /**
     * @param list<int|string> $path  raw path; keys are attacker-controlled, use {@see toLogString()} for output
     * @param bool             $isKey true if the key itself matched, not its value
     */
    public function __construct(
        public InputSource $source,
        public array $path,
        public bool $isKey = false,
    ) {
    }

    /**
     * Single-line, ASCII-only and bounded representation.
     */
    public function toLogString(): string
    {
        $segments = [];
        foreach (\array_slice($this->path, 0, self::MAX_LOG_SEGMENTS) as $segment) {
            $safe = (string) \preg_replace('/[^A-Za-z0-9_-]/', '?', (string) $segment);
            $segments[] = \substr($safe, 0, self::MAX_LOG_SEGMENT_LENGTH);
        }

        if ($this->isKey && $segments !== []) {
            // the key is the payload, so do not repeat it
            $segments[\count($segments) - 1] = '[key]';
        }

        if (\count($this->path) > self::MAX_LOG_SEGMENTS) {
            $segments[] = '[...]';
        }

        return \implode('.', [$this->source->value, ...$segments]);
    }
}
