<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Integration\Fail2ban;

/**
 * Closed list on purpose: no application data can end up in the log.
 *
 * There is no event for IDS findings: a false positive must not lock somebody out of the whole server.
 */
enum Fail2banEvent: string
{
    case AuthenticationFailure = 'auth_failure';
    case RateLimitExceeded = 'rate_limit';
    case AbuseConfirmed = 'abuse';
}
