<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Integration\Fail2ban;

use voku\PhpSecurity\Network\IpAddress;

/**
 * The contract between {@see Fail2banLogger} and the generated filter. Change both sides here or not at all.
 */
final class LogFormat
{
    private const string TAG = 'php-security:';

    /**
     * Always UTC, so daylight saving time and different time zones in PHP and Fail2ban do not matter.
     */
    public static function line(Fail2banEvent $event, IpAddress $ip, \DateTimeImmutable $time): string
    {
        return \sprintf(
            '%s %s event=%s ip=%s',
            $time->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d\TH:i:sO'),
            self::TAG,
            $event->value,
            $ip->value,
        );
    }

    /**
     * Already escaped for Fail2ban's ini files ("%" => "%%").
     */
    public static function datePattern(): string
    {
        return '^%%Y-%%m-%%dT%%H:%%M:%%S%%z';
    }

    /**
     * Fail2ban removes the date before it applies the expression. <ADDR> accepts IP addresses only,
     * <HOST> would also resolve host names.
     *
     * @param non-empty-list<Fail2banEvent> $events
     */
    public static function failRegex(array $events): string
    {
        $values = \array_map(static fn (Fail2banEvent $event): string => $event->value, $events);

        return '^\s*' . self::TAG . ' event=(?:' . \implode('|', $values) . ') ip=<ADDR>$';
    }
}
