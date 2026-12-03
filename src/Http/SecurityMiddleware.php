<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Http;

use ItpContext\Attribute\Rule as ArchitectureRule;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;
use voku\PhpSecurity\Architecture\ArchitectureRules;
use voku\PhpSecurity\Report\ReportContext;
use voku\PhpSecurity\Report\SecurityReport;
use voku\PhpSecurity\Request\RequestInput;
use voku\PhpSecurity\SecurityMonitor;

/**
 * PSR-15 middleware. Never modifies the input, the handlers get the report as request attribute:
 * `$request->getAttribute(SecurityReport::class)`.
 *
 * Put it behind the middleware which parses the body.
 */
#[ArchitectureRule(ArchitectureRules::OptionalIntegrationsAreSuggested)]
final readonly class SecurityMiddleware implements MiddlewareInterface
{
    /** @var (\Closure(ServerRequestInterface): ReportContext)|null */
    private ?\Closure $contextFactory;

    /**
     * @param ResponseFactoryInterface|RequestHandlerInterface        $onBlock        factory = empty 403 response, or your own handler
     * @param (\Closure(ServerRequestInterface): ReportContext)|null $contextFactory values for the reports
     * @param SecurityHeaders|null                                   $headers        optional response security headers
     */
    public function __construct(
        private SecurityMonitor $monitor,
        private ResponseFactoryInterface|RequestHandlerInterface $onBlock,
        ?\Closure $contextFactory = null,
        private ?SecurityHeaders $headers = null,
    ) {
        $this->contextFactory = $contextFactory;
    }

    #[\Override]
    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $context = $this->contextFactory === null ? new ReportContext() : ($this->contextFactory)($request);
        $report = $this->monitor->inspectRequest(RequestInput::fromPsr7($request), $context);
        $request = $request->withAttribute(SecurityReport::class, $report);

        if (!$report->isBlocked()) {
            return $this->withHeaders($handler->handle($request));
        }

        if ($this->onBlock instanceof RequestHandlerInterface) {
            return $this->withHeaders($this->onBlock->handle($request));
        }

        // no details: they would only help to tune the payload
        return $this->withHeaders(
            $this->onBlock->createResponse(403)->withHeader('Cache-Control', 'no-store'),
        );
    }

    private function withHeaders(ResponseInterface $response): ResponseInterface
    {
        return $this->headers !== null ? $this->headers->applyToPsr7($response) : $response;
    }
}
