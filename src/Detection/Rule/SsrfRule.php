<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Detection\Rule;

use voku\PhpSecurity\Detection\Confidence;
use voku\PhpSecurity\Detection\Pattern;
use voku\PhpSecurity\Detection\Rule;
use voku\PhpSecurity\Detection\Severity;

/**
 * Server-Side Request Forgery (SSRF) indicators (CWE-918).
 * Catches cloud instance metadata endpoints and hazardous protocol handlers.
 */
final class SsrfRule implements Rule
{
    public const string ID = 'SSRF-001';

    #[\Override]
    public function id(): string
    {
        return self::ID;
    }

    #[\Override]
    public function severity(): Severity
    {
        return Severity::High;
    }

    #[\Override]
    public function confidence(): Confidence
    {
        return Confidence::Deterministic;
    }

    private const array PATTERNS = [
        // Cloud metadata service IPv4 address (AWS, GCP, Azure, OpenStack) & ECS / WireServer
        '/\b169\.254\.(?:169\.254|170\.2)\b/i',
        '/\b168\.63\.129\.16\b/i',
        // AWS IMDSv2 IPv6 and IPv4-mapped IPv6 hex endpoints
        '/\bfd00:ec2::254\b/i',
        '/::ffff:a9fe:a9fe\b/i',
        // Integer / hex / octal obfuscated 169.254.169.254 inside URL authority
        '~https?://(?:2852039166|0xa9fea9fe|0251\.0376\.0251\.0376)(?::\d+|/|$)~i',
        // GCP metadata hostname
        '/\bmetadata\.google\.internal\b/i',
        // Alibaba Cloud metadata service
        '/\b100\.100\.100\.200\b/i',
        // Dangerous network protocols commonly abused in SSRF payload smuggling
        '/\b(?:gopher|dict|tftp|ldap|ldaps):\/\//i',
    ];

    #[\Override]
    public function matches(string $value): bool
    {
        if (\strpbrk($value, ':.%') === false) {
            return false;
        }

        foreach (\array_unique([$value, \rawurldecode($value)]) as $candidate) {
            foreach (self::PATTERNS as $pattern) {
                if (Pattern::matches($pattern, $candidate)) {
                    return true;
                }
            }
        }

        return false;
    }
}
