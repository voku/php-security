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
     *
     * A name with other characters than A-Z a-z 0-9 _ - is not repeated, and neither are the names below it: if JSON or
     * text is sent as a form, PHP turns the *content* of the body into names. A name of only these characters is shown.
     */
    public function toLogString(): string
    {
        $segments = [];
        $isPlain = true;
        foreach (\array_slice($this->path, 0, self::MAX_LOG_SEGMENTS) as $segment) {
            $isPlain = $isPlain && \preg_match('/^[A-Za-z0-9_-]*$/D', (string) $segment) === 1;
            $segments[] = $isPlain ? \substr((string) $segment, 0, self::MAX_LOG_SEGMENT_LENGTH) : '[name]';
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
