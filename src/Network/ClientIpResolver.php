<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Network;

use ItpContext\Attribute\Rule as ArchitectureRule;
use voku\PhpSecurity\Architecture\ArchitectureRules;

/**
 * Walks X-Forwarded-For from right to left and returns the first address which is not one of your proxies.
 *
 * Everything left of that address was sent by the client and is never trusted.
 */
#[ArchitectureRule(ArchitectureRules::SecurityFailuresStayVisible)]
final readonly class ClientIpResolver
{
    private const int MAX_HOPS = 32;

    /** @var list<IpRange> */
    private array $trustedProxies;

    /**
     * @param list<string> $trustedProxies IPs or CIDR ranges; empty = REMOTE_ADDR only
     */
    public function __construct(array $trustedProxies = [])
    {
        $this->trustedProxies = \array_map(IpRange::parse(...), $trustedProxies);
    }

    /**
     * @param string $forwardedFor value of X-Forwarded-For, only used if the peer is a trusted proxy
     *
     * @return IpAddress|null null = the client is unknown, never falls back to the address of a proxy
     */
    public function resolve(string $remoteAddr, string $forwardedFor = ''): ?IpAddress
    {
        $ip = IpAddress::tryParse($remoteAddr);
        if ($ip === null || !$this->isTrustedProxy($ip)) {
            return $ip;
        }

        $hops = \array_reverse(\explode(',', $forwardedFor));
        if (\count($hops) > self::MAX_HOPS) {
            $hops = \array_slice($hops, 0, self::MAX_HOPS);
        }

        foreach ($hops as $hop) {
            $ip = self::parseHop(\trim($hop));
            if ($ip === null) {
                // do not skip garbage: the next entry might be attacker-controlled
                return null;
            }
            if (!$this->isTrustedProxy($ip)) {
                return $ip;
            }
        }

        return null;
    }

    /**
     * @param array<array-key, mixed>|null $server null = $_SERVER
     */
    public function resolveFromServer(?array $server = null): ?IpAddress
    {
        $server ??= $_SERVER;
        $remoteAddr = $server['REMOTE_ADDR'] ?? '';
        $forwardedFor = $server['HTTP_X_FORWARDED_FOR'] ?? '';

        return $this->resolve(
            \is_string($remoteAddr) ? $remoteAddr : '',
            \is_string($forwardedFor) ? $forwardedFor : '',
        );
    }

    private function isTrustedProxy(IpAddress $ip): bool
    {
        foreach ($this->trustedProxies as $range) {
            if ($ip->isInside($range)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Some proxies add the port: "192.0.2.1:1234" or "[2001:db8::1]:1234".
     */
    private static function parseHop(string $hop): ?IpAddress
    {
        if (\preg_match('/^\[([0-9a-f:.]+)\](?::\d{1,5})?$/Di', $hop, $match) === 1) {
            return IpAddress::tryParse($match[1]);
        }
        if (\preg_match('/^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$/D', $hop, $match) === 1) {
            return IpAddress::tryParse($match[1]);
        }

        return IpAddress::tryParse($hop);
    }
}
