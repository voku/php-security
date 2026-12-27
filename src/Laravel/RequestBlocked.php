<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Laravel;

use Symfony\Component\HttpKernel\Exception\HttpException;
use voku\PhpSecurity\Report\SecurityReport;

/**
 * Laravel answers with its page for 403, or with JSON. For your own answer: `$exceptions->render(fn (RequestBlocked $blocked) => ...)`.
 *
 * Do not show what was found, it would only help to tune the payload. The ID of the report is fine.
 */
final class RequestBlocked extends HttpException
{
    public function __construct(public readonly SecurityReport $report)
    {
        parent::__construct(403, 'This request was blocked.', headers: ['Cache-Control' => 'no-store']);
    }
}
