<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Report;

use voku\PhpSecurity\Network\IpAddress;

/**
 * What your application knows about the request. Nothing is collected automatically.
 */
final readonly class ReportContext
{
    public ?string $requestId;

    /**
     * @param IpAddress|null                            $clientIp   personal data in many jurisdictions, see ClientIpResolver
     * @param string|null                               $requestId  dropped if it contains unexpected characters
     * @param array<string, bool|float|int|string|null> $attributes e.g. route name, user ID or tenant; reported as they are,
     *                                                              so do not put raw input or full URLs in here
     */
    public function __construct(
        public ?IpAddress $clientIp = null,
        ?string $requestId = null,
        public array $attributes = [],
    ) {
        $this->requestId = $requestId !== null && \preg_match('/^[A-Za-z0-9._-]{1,128}$/D', $requestId) === 1 ? $requestId : null;
    }
}
