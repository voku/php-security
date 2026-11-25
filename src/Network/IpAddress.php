<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Network;

/**
 * Canonical IP address: lower case, compressed IPv6, IPv4-mapped IPv6 as plain IPv4.
 */
final readonly class IpAddress implements \Stringable
{
    private function __construct(
        private string $binary,
        public string $value,
    ) {
    }

    public static function tryParse(string $ip): ?self
    {
        if (\filter_var($ip, \FILTER_VALIDATE_IP) === false) {
            return null;
        }

        $binary = \inet_pton($ip);
        if ($binary === false) {
            return null;
        }

        // otherwise ::ffff:192.0.2.1 and 192.0.2.1 would be two different clients
        $mappedPrefix = \str_repeat("\0", 10) . "\xFF\xFF";
        if (\strlen($binary) === 16 && \str_starts_with($binary, $mappedPrefix)) {
            $binary = \substr($binary, 12);
        }

        $value = \inet_ntop($binary);

        return $value === false ? null : new self($binary, $value);
    }

    public function isInside(IpRange $range): bool
    {
        return $range->containsBinary($this->binary);
    }

    #[\Override]
    public function __toString(): string
    {
        return $this->value;
    }
}
