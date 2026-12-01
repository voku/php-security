<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Integration\Fail2ban;

use Psr\Log\LoggerInterface;
use voku\PhpSecurity\Network\IpAddress;
use voku\PhpSecurity\Output\LineWriter;
use voku\PhpSecurity\Output\WriteFailed;

/**
 * Reports events, Fail2ban decides about retries and bans.
 */
final readonly class Fail2banLogger
{
    /**
     * @param LoggerInterface|null $failureLogger gets write errors as "critical" instead of an exception
     */
    public function __construct(
        private LineWriter $writer,
        private ?LoggerInterface $failureLogger = null,
    ) {
    }

    /**
     * @throws WriteFailed if there is no failure logger
     */
    public function authenticationFailed(?IpAddress $clientIp): bool
    {
        return $this->report(Fail2banEvent::AuthenticationFailure, $clientIp);
    }

    /**
     * @param IpAddress|null $clientIp result of ClientIpResolver; null (unknown client) is never logged,
     *                                 a fallback to the proxy address would ban all users at once
     *
     * @return bool true if the line was written
     *
     * @throws WriteFailed if there is no failure logger
     */
    public function report(Fail2banEvent $event, ?IpAddress $clientIp, \DateTimeImmutable $time = new \DateTimeImmutable()): bool
    {
        if ($clientIp === null) {
            $this->failureLogger?->warning('Fail2ban event not logged: the client IP is unknown, check the trusted proxies.', [
                'event' => $event->value,
            ]);

            return false;
        }

        try {
            $this->writer->write(LogFormat::line($event, $clientIp, $time));
        } catch (WriteFailed $e) {
            if ($this->failureLogger === null) {
                throw $e;
            }
            $this->failureLogger->critical('Fail2ban event could not be written, brute force protection is degraded.', [
                'event' => $event->value,
                'exception' => $e,
            ]);

            return false;
        }

        return true;
    }
}
