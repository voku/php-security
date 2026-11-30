<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use voku\PhpSecurity\Network\ClientIpResolver;
use voku\PhpSecurity\Network\IpAddress;
use voku\PhpSecurity\Network\IpRange;

final class NetworkTest extends TestCase
{
    /**
     * @param list<string> $proxies
     */
    #[DataProvider('provideClients')]
    public function testResolve(?string $expected, array $proxies, string $remoteAddr, string $forwardedFor): void
    {
        self::assertSame($expected, (new ClientIpResolver($proxies))->resolve($remoteAddr, $forwardedFor)?->value);
    }

    /**
     * @return iterable<string, array{string|null, list<string>, string, string}>
     */
    public static function provideClients(): iterable
    {
        yield 'no proxy' => ['192.0.2.1', [], '192.0.2.1', ''];
        yield 'header is ignored without proxies' => ['192.0.2.1', [], '192.0.2.1', '198.51.100.1'];
        yield 'header is ignored from untrusted peers' => ['192.0.2.1', ['10.0.0.0/8'], '192.0.2.1', '198.51.100.1'];
        yield 'one proxy' => ['198.51.100.1', ['10.0.0.0/8'], '10.0.0.1', '198.51.100.1'];
        yield 'spoofed entry on the left' => ['198.51.100.1', ['10.0.0.0/8'], '10.0.0.1', '203.0.113.9, 198.51.100.1'];
        yield 'two proxies' => ['198.51.100.1', ['10.0.0.0/8'], '10.0.0.1', '203.0.113.9, 198.51.100.1, 10.0.0.2'];
        yield 'missing header' => [null, ['10.0.0.0/8'], '10.0.0.1', ''];
        yield 'only proxies' => [null, ['10.0.0.0/8'], '10.0.0.1', '10.0.0.3, 10.0.0.2'];
        yield 'garbage' => [null, ['10.0.0.0/8'], '10.0.0.1', '198.51.100.1, unknown'];
        yield 'log injection' => [null, ['10.0.0.0/8'], '10.0.0.1', "198.51.100.1\nfoo"];
        yield 'invalid remote address' => [null, [], 'unix:', '198.51.100.1'];
        yield 'port' => ['198.51.100.1', ['10.0.0.1'], '10.0.0.1', '198.51.100.1:4711'];
        yield 'IPv6' => ['2001:db8::1', ['fd00::/8'], 'fd00::1', '2001:DB8:0::1'];
        yield 'IPv6 with port' => ['2001:db8::1', ['fd00::/8'], 'fd00::1', '[2001:db8::1]:4711'];
        yield 'mapped proxy' => ['198.51.100.1', ['10.0.0.0/8'], '::ffff:10.0.0.1', '198.51.100.1'];
        yield 'mapped client' => ['198.51.100.1', [], '::ffff:198.51.100.1', ''];
        yield 'too many hops' => [null, ['10.0.0.0/8'], '10.0.0.1', '198.51.100.1' . \str_repeat(',10.0.0.2', 40)];
    }

    public function testResolveFromServer(): void
    {
        $resolver = new ClientIpResolver(['10.0.0.1']);

        self::assertSame('192.0.2.1', $resolver->resolveFromServer(['REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_FORWARDED_FOR' => '192.0.2.1'])?->value);
        self::assertNull($resolver->resolveFromServer([]));
    }

    #[DataProvider('provideRanges')]
    public function testRange(bool $expected, string $range, string $ip): void
    {
        self::assertSame($expected, IpAddress::tryParse($ip)?->isInside(IpRange::parse($range)));
    }

    /**
     * @return iterable<array{bool, string, string}>
     */
    public static function provideRanges(): iterable
    {
        yield [true, '192.0.2.0/24', '192.0.2.255'];
        yield [false, '192.0.2.0/24', '192.0.3.0'];
        yield [true, '192.0.2.128/25', '192.0.2.129'];
        yield [false, '192.0.2.128/25', '192.0.2.127'];
        yield [true, '0.0.0.0/0', '203.0.113.1'];
        yield [false, '0.0.0.0/0', '2001:db8::1'];
        yield [true, '192.0.2.1', '192.0.2.1'];
        yield [false, '192.0.2.1', '192.0.2.2'];
        yield [true, '2001:db8::/33', '2001:db8:7fff::1'];
        yield [false, '2001:db8::/33', '2001:db8:8000::1'];
    }

    #[DataProvider('provideInvalidRanges')]
    public function testInvalidRange(string $range): void
    {
        $this->expectException(\InvalidArgumentException::class);
        IpRange::parse($range);
    }

    /**
     * @return iterable<array{string}>
     */
    public static function provideInvalidRanges(): iterable
    {
        foreach (['', 'x', '192.0.2.0/33', '192.0.2.0/', '192.0.2.0/-1', '192.0.2.0/24/1', '192.0.2.0/ 8', "192.0.2.1\n", 'localhost', '2001:db8::/129'] as $range) {
            yield [$range];
        }
    }

    public function testAddressesAreCanonical(): void
    {
        $ipv6 = IpAddress::tryParse('2001:0DB8:0:0::1');
        self::assertNotNull($ipv6);
        self::assertSame('2001:db8::1', $ipv6->value);
        self::assertSame('2001:db8::1', $ipv6->__toString());

        $mapped = IpAddress::tryParse('::ffff:192.0.2.1');
        self::assertNotNull($mapped);
        self::assertSame('192.0.2.1', (string) $mapped);
        self::assertSame('192.0.2.1', $mapped->__toString());

        $range = IpRange::parse('192.0.2.0/24');
        self::assertSame('192.0.2.0/24', (string) $range);
        self::assertSame('192.0.2.0/24', $range->__toString());

        $singleIpRange = IpRange::parse('192.0.2.1');
        self::assertSame('192.0.2.1', (string) $singleIpRange);

        foreach (['', '192.0.2.999', '192.0.2.1 ', "192.0.2.1\n", 'fe80::1%eth0', '0x7f.1', 'localhost', '192.0.2.1/32'] as $ip) {
            self::assertNull(IpAddress::tryParse($ip), $ip);
        }
    }
}
