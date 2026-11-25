<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Sanitization;

final readonly class SanitizationResult
{
    public function __construct(
        public string $value,
        public bool $wasModified,
    ) {
    }
}
