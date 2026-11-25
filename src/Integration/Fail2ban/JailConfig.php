<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Integration\Fail2ban;

use voku\PhpSecurity\Network\IpRange;

/**
 * Validated settings. Every value ends up in config files owned by root, so the checks are strict allow-lists.
 */
final readonly class JailConfig
{
    /** @var list<IpRange> */
    public array $ignoreIps;

    /**
     * @param string                        $name      also part of the firewall chain name, therefore max. 24 characters
     * @param non-empty-list<Fail2banEvent> $events
     * @param non-empty-list<string>        $ports     service names or port numbers
     * @param list<string>                  $ignoreIps never banned, e.g. your proxies and monitoring
     */
    public function __construct(
        public string $name = 'php-security-auth',
        public string $logPath = '/var/log/php-security/fail2ban.log',
        public array $events = [Fail2banEvent::AuthenticationFailure],
        public int $maxRetry = 5,
        public int $findTime = 600,
        public int $banTime = 3600,
        public array $ports = ['http', 'https'],
        array $ignoreIps = [],
        public string $logOwner = 'www-data',
        public bool $enabled = false,
    ) {
        if (\preg_match('/^[a-z][a-z0-9-]{0,23}$/D', $name) !== 1) {
            // iptables chain names are limited to 28 characters including Fail2ban's "f2b-" prefix
            throw new \InvalidArgumentException('The name must match [a-z][a-z0-9-]* and have at most 24 characters.');
        }
        if (\preg_match('~^(?:/[A-Za-z0-9_-][A-Za-z0-9._-]*)+$~D', $logPath) !== 1) {
            throw new \InvalidArgumentException('The log path must be absolute and may only contain A-Z a-z 0-9 . _ - / (no hidden or parent directories).');
        }
        if (\preg_match('/^[a-z_][a-z0-9_-]{0,31}$/D', $logOwner) !== 1) {
            throw new \InvalidArgumentException('The log owner must be a plain user name.');
        }
        if ($maxRetry < 1 || $findTime < 1 || $banTime < 1) {
            throw new \InvalidArgumentException('maxRetry, findTime and banTime must be positive.');
        }
        foreach ($ports as $port) {
            $isNumber = \preg_match('/^[1-9]\d{0,4}$/D', $port) === 1 && (int) $port <= 65535;
            if (!$isNumber && \preg_match('/^[a-z][a-z0-9-]{0,14}$/D', $port) !== 1) {
                throw new \InvalidArgumentException('Ports must be numbers or service names.');
            }
        }

        $this->ignoreIps = \array_map(IpRange::parse(...), $ignoreIps);
    }
}
