<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Laravel;

use Illuminate\Http\Request;
use Illuminate\Routing\Route;
use Symfony\Component\HttpFoundation\Response;
use voku\PhpSecurity\Network\IpAddress;
use voku\PhpSecurity\Report\ReportContext;
use voku\PhpSecurity\Report\SecurityReport;
use voku\PhpSecurity\Request\RequestInput;
use voku\PhpSecurity\SecurityProfile;

/**
 * Inspects the request, and blocks it if the level of config/php-security.php says so. Never modifies the input.
 *
 * Add it to your middleware groups, before everything else: the reports then contain the route. The controllers get the report with
 * `$request->attributes->get(SecurityReport::class)`.
 */
final readonly class InspectRequest
{
    public function __construct(
        private SecurityProfile $profile,
        private Configuration $configuration,
    ) {
    }

    /**
     * @param \Closure(Request): Response $next
     *
     * @throws RequestBlocked
     */
    public function handle(Request $request, \Closure $next): Response
    {
        $input = RequestInput::fromHttpFoundation($request);
        if ($this->configuration->hasOpaqueBody($request)) {
            $input = $input->withoutBody();
        }

        $report = $this->profile
            ->withExclusions(...$this->configuration->exclusionsFor($request))
            ->buildMonitor()
            ->inspectRequest($input, $this->context($request));
        $request->attributes->set(SecurityReport::class, $report);

        if ($report->isBlocked()) {
            throw new RequestBlocked($report);
        }

        return $next($request);
    }

    private function context(Request $request): ReportContext
    {
        // not route(): as global middleware there is no route yet, and Laravel 12 and 13 disagree about the type
        $route = $request->getRouteResolver()();

        return new ReportContext(
            clientIp: $this->configuration->reportClientIp ? IpAddress::tryParse($request->ip() ?? '') : null,
            // "POST articles/{article}": the pattern, not what the client sent
            attributes: $route instanceof Route ? ['route' => $request->getMethod() . ' ' . $route->uri()] : [],
        );
    }
}
