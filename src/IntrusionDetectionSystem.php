<?php

declare(strict_types=1);

namespace voku\PhpSecurity;

use Psr\Log\LoggerInterface;
use voku\PhpSecurity\Detection\Exclusion;
use voku\PhpSecurity\Detection\FrameworkExclusions;
use voku\PhpSecurity\Detection\IntrusionDetector;
use voku\PhpSecurity\Http\SecurityHeaders;
use voku\PhpSecurity\Network\ClientIpResolver;
use voku\PhpSecurity\Policy\Policy;
use voku\PhpSecurity\Report\PsrLogReporter;
use voku\PhpSecurity\Report\ReportContext;
use voku\PhpSecurity\Report\SecurityReport;
use voku\PhpSecurity\Request\RequestInput;

/**
 * High-level Intrusion Detection System (IDS) orchestrator for global and legacy request lifecycles.
 */
class IntrusionDetectionSystem
{
    private SecurityMonitor $monitor;

    private ClientIpResolver $ipResolver;

    /**
     * @var (callable(SecurityReport, bool): void)|null
     */
    private $onAttack;

    /**
     * @var callable(): void
     */
    private $exitHandler;

    private ?SecurityHeaders $securityHeaders;

    /**
     * @var callable(string): void
     */
    private $headerSender;

    /**
     * @param (callable(SecurityReport, bool): void)|null $onAttack
     * @param (callable(): void)|null                     $exitHandler
     * @param (callable(string): void)|null               $headerSender
     */
    public function __construct(
        ?SecurityMonitor $monitor = null,
        ?ClientIpResolver $ipResolver = null,
        ?callable $onAttack = null,
        ?callable $exitHandler = null,
        ?SecurityHeaders $securityHeaders = null,
        ?callable $headerSender = null,
    ) {
        $this->monitor = $monitor ?? new SecurityMonitor(IntrusionDetector::defaults(), Policy::enforce());
        $this->ipResolver = $ipResolver ?? new ClientIpResolver();
        $this->onAttack = $onAttack;
        $this->securityHeaders = $securityHeaders;
        $this->exitHandler = $exitHandler ?? static function (): void {
            // @codeCoverageIgnoreStart
            exit(0);
            // @codeCoverageIgnoreEnd
        };
        $this->headerSender = $headerSender ?? static function (string $header): void {
            // @codeCoverageIgnoreStart
            \header($header);
            // @codeCoverageIgnoreEnd
        };
    }

    /**
     * Convenience factory for quick setup with optional exclusions and logger.
     *
     * @param list<Exclusion> $exclusions
     */
    public static function defaults(
        array $exclusions = [],
        ?LoggerInterface $logger = null,
        int $threshold = 8,
        ?callable $onAttack = null,
        ?SecurityHeaders $securityHeaders = null,
    ): self {
        $detector = IntrusionDetector::defaults($exclusions);
        $policy = Policy::enforce(threshold: $threshold);
        $reporters = $logger !== null ? [new PsrLogReporter($logger)] : [];

        return new self(
            new SecurityMonitor($detector, $policy, $reporters),
            null,
            $onAttack,
            null,
            $securityHeaders,
        );
    }

    /**
     * Level 0: Never blocks; ideal Day-1 safe integration for legacy projects.
     *
     * @param list<Exclusion> $exclusions
     */
    public static function observeOnly(
        ?LoggerInterface $logger = null,
        array $exclusions = [],
    ): self {
        return self::forLevel(SecurityLevel::Observe, $exclusions, $logger);
    }

    /**
     * Builds an IDS configured for a PHPStan-like progressive security level (0..4 / observe..max).
     *
     * @param list<Exclusion> $exclusions
     */
    public static function forLevel(
        SecurityLevel|int|string $level,
        array $exclusions = [],
        ?LoggerInterface $logger = null,
        ?SecurityHeaders $securityHeaders = null,
        ?callable $onAttack = null,
    ): self {
        $profile = SecurityProfile::level($level)->withExclusions(...$exclusions);
        if ($logger !== null) {
            $profile = $profile->withReporters([new PsrLogReporter($logger)]);
        }

        return new self(
            $profile->buildMonitor(),
            null,
            $onAttack,
            null,
            $securityHeaders,
        );
    }

    /**
     * Out-of-the-box WordPress preset (with safe editor/redirect exclusions and security headers).
     */
    public static function forWordPress(
        SecurityLevel|int|string $level = SecurityLevel::Standard,
        ?LoggerInterface $logger = null,
        ?SecurityHeaders $securityHeaders = null,
    ): self {
        return self::forLevel(
            $level,
            FrameworkExclusions::wordpress(),
            $logger,
            $securityHeaders ?? SecurityHeaders::defaults(),
        );
    }

    /**
     * Out-of-the-box Laravel preset (with CSRF/session cookie exclusions and security headers).
     */
    public static function forLaravel(
        SecurityLevel|int|string $level = SecurityLevel::Standard,
        ?LoggerInterface $logger = null,
        ?SecurityHeaders $securityHeaders = null,
    ): self {
        return self::forLevel(
            $level,
            FrameworkExclusions::laravel(),
            $logger,
            $securityHeaders ?? SecurityHeaders::defaults(),
        );
    }

    /**
     * Inspects the current request (defaults to globals with JSON body support and resolved client IP).
     */
    public function inspect(?RequestInput $input = null, ?ReportContext $context = null): SecurityReport
    {
        $input ??= RequestInput::fromGlobalsWithJsonFallback();
        $context ??= new ReportContext(clientIp: $this->ipResolver->resolveFromServer());

        return $this->monitor->inspectRequest($input, $context);
    }

    /**
     * Checks the request for security violations and optionally emits configured response security headers.
     * Compatible with classic IDS::protection(bool $exitAfterAttack = true) contracts.
     *
     * @return bool true if request is allowed, false if blocked/attack detected
     */
    public function protection(bool $exitAfterAttack = true): bool
    {
        $this->securityHeaders?->send();

        $report = $this->inspect();

        if ($report->isBlocked()) {
            if ($this->onAttack !== null) {
                ($this->onAttack)($report, $exitAfterAttack);
            } else {
                $this->defaultOnAttack($report, $exitAfterAttack);
            }

            return false;
        }

        return true;
    }

    public function getMonitor(): SecurityMonitor
    {
        return $this->monitor;
    }

    public function getIpResolver(): ClientIpResolver
    {
        return $this->ipResolver;
    }

    public function getSecurityHeaders(): ?SecurityHeaders
    {
        return $this->securityHeaders;
    }

    private function defaultOnAttack(SecurityReport $report, bool $exitAfterAttack): void
    {
        if ($exitAfterAttack) {
            if (!\headers_sent()) {
                \http_response_code(403);
                ($this->headerSender)('Cache-Control: no-store');
            }

            echo '<b>WARNING:</b> Security violation detected. Execution stopped for security reasons.';

            ($this->exitHandler)();
        }
    }
}
