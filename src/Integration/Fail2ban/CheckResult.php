<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Integration\Fail2ban;

final readonly class CheckResult
{
    public function __construct(
        public CheckStatus $status,
        public string $name,
        public string $message,
    ) {
    }
}
