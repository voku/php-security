<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Integration\Fail2ban;

enum CheckStatus: string
{
    case Pass = 'PASS';
    case Warn = 'WARN';
    case Fail = 'FAIL';

    /**
     * Could not be checked. Never reported as PASS.
     */
    case Unknown = 'UNKNOWN';
}
