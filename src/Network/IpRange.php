<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Network;

/**
 * Single IP or CIDR range.
 */
final readonly class IpRange implements \Stringable
{
    private function __construct(
        private string $network,
        private int $bits,
        public string $value,
    ) {
    }

    /**
     * @throws \InvalidArgumentException
     */
    public static function parse(string $range): self
    {
        $parts = \explode('/', $range);
        $ip = \count($parts) <= 2 ? IpAddress::tryParse($parts[0]) : null;
        $network = $ip === null ? false : \inet_pton($ip->value);
        if ($ip === null || $network === false) {
            throw new \InvalidArgumentException('Invalid IP address or CIDR range.');
        }

        $maxBits = \strlen($network) * 8;
        $bits = $parts[1] ?? (string) $maxBits;
        if (!\ctype_digit($bits) || \strlen($bits) > 3 || (int) $bits > $maxBits) {
            // also hits ::ffff:192.0.2.0/120, please write it as IPv4
            throw new \InvalidArgumentException('Invalid CIDR prefix length.');
        }

        return new self($network, (int) $bits, $ip->value . ((int) $bits === $maxBits ? '' : '/' . (int) $bits));
    }

    /**
     * @internal
     */
    public function containsBinary(string $ip): bool
    {
        if (\strlen($ip) !== \strlen($this->network)) {
            return false;
        }

        $fullBytes = \intdiv($this->bits, 8);
        if (\substr($ip, 0, $fullBytes) !== \substr($this->network, 0, $fullBytes)) {
            return false;
        }

        $restBits = $this->bits % 8;
        if ($restBits === 0) {
            return true;
        }

        $mask = (0xFF << (8 - $restBits)) & 0xFF;

        return (\ord($ip[$fullBytes]) & $mask) === (\ord($this->network[$fullBytes]) & $mask);
    }

    #[\Override]
    public function __toString(): string
    {
        return $this->value;
    }
}
