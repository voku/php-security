<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Http;

use Psr\Http\Message\ResponseInterface;
use voku\PhpSecurity\Guard\GuardViolation;
use voku\PhpSecurity\Guard\HeaderValueGuard;

/**
 * Out-of-the-box HTTP security response headers with header-injection validation.
 *
 * Designed to harden WordPress, Laravel, Symfony, PSR-7, and custom PHP responses safely.
 */
final readonly class SecurityHeaders
{
    /**
     * @param array<string, string> $headers
     */
    private function __construct(
        private array $headers,
        private bool $overwriteByDefault = false,
    ) {
        foreach ($headers as $name => $value) {
            // a token (RFC 9110): after a space or a colon in the name, the rest would be sent as a part of the value
            if (\preg_match('/^[A-Za-z0-9!#$%&\'*+.^_`|~-]+$/D', $name) !== 1) {
                throw new GuardViolation('The header name is not valid.');
            }
            HeaderValueGuard::assertSafe($value);
        }
    }

    /**
     * Safe baseline headers compatible with almost any web application (including inline CMS themes/scripts).
     */
    public static function defaults(): self
    {
        return new self([
            'X-Content-Type-Options' => 'nosniff',
            'X-Frame-Options' => 'SAMEORIGIN',
            'Referrer-Policy' => 'strict-origin-when-cross-origin',
            'X-Permitted-Cross-Domain-Policies' => 'none',
        ]);
    }

    /**
     * Strict hardening headers for HTTPS-first modern apps and APIs (adds HSTS and COOP/CORP).
     */
    public static function strict(string $csp = "default-src 'self'; base-uri 'self'; frame-ancestors 'self'"): self
    {
        return self::defaults()
            ->withHsts()
            ->withHeader('Cross-Origin-Opener-Policy', 'same-origin')
            ->withHeader('Cross-Origin-Resource-Policy', 'same-origin')
            ->withCsp($csp);
    }

    /**
     * Restrictive header set for API responses; assess cross-origin usage before enabling.
     */
    public static function api(): self
    {
        return new self([
            'X-Content-Type-Options' => 'nosniff',
            'Referrer-Policy' => 'no-referrer',
            'Cross-Origin-Resource-Policy' => 'same-origin',
            'Content-Security-Policy' => "default-src 'none'; frame-ancestors 'none'",
        ]);
    }

    /**
     * @param array<string, string> $headers
     * @param bool                  $overwriteByDefault true = applyToPsr7() and send() replace existing headers, unless they
     *                                                  are called with "overwrite: false"
     */
    public static function custom(array $headers, bool $overwriteByDefault = false): self
    {
        return new self($headers, $overwriteByDefault);
    }

    public function withFrameOptions(string $value = 'DENY'): self
    {
        return $this->withHeader('X-Frame-Options', $value);
    }

    public function withCsp(string $policy): self
    {
        return $this->withHeader('Content-Security-Policy', $policy);
    }

    public function withHsts(int $maxAge = 31536000, bool $includeSubDomains = true, bool $preload = false): self
    {
        if ($maxAge < 0) {
            throw new \InvalidArgumentException('HSTS max-age must not be negative.');
        }

        $value = 'max-age=' . $maxAge;
        if ($includeSubDomains) {
            $value .= '; includeSubDomains';
        }
        if ($preload) {
            $value .= '; preload';
        }

        return $this->withHeader('Strict-Transport-Security', $value);
    }

    public function withHeader(string $name, string $value): self
    {
        $headers = $this->headers;
        $headers[$name] = $value;

        return new self($headers, $this->overwriteByDefault);
    }

    public function without(string ...$names): self
    {
        $remove = [];
        foreach ($names as $name) {
            $remove[\strtolower($name)] = true;
        }

        $headers = [];
        foreach ($this->headers as $name => $value) {
            if (!isset($remove[\strtolower($name)])) {
                $headers[$name] = $value;
            }
        }

        return new self($headers, $this->overwriteByDefault);
    }

    /**
     * @return array<string, string>
     */
    public function all(): array
    {
        return $this->headers;
    }

    /**
     * @param bool|null $overwrite null = existing headers are kept, but replaced by the headers of FileResponseHeaders
     */
    public function applyToPsr7(ResponseInterface $response, ?bool $overwrite = null): ResponseInterface
    {
        $overwrite ??= $this->overwriteByDefault;
        foreach ($this->headers as $name => $value) {
            if ($overwrite || !$response->hasHeader($name)) {
                $response = $response->withHeader($name, $value);
            }
        }

        return $response;
    }

    /**
     * Emits the headers using PHP's header() function if headers have not been sent yet.
     *
     * @param bool|null $overwrite null = added to existing headers, but the headers of FileResponseHeaders replace them
     */
    public function send(?bool $overwrite = null): void
    {
        // @codeCoverageIgnoreStart
        if (\PHP_SAPI === 'cli' || \headers_sent()) {
            return;
        }

        foreach ($this->headers as $name => $value) {
            \header($name . ': ' . $value, $overwrite ?? $this->overwriteByDefault);
        }
        // @codeCoverageIgnoreEnd
    }
}
