<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Laravel;

use Illuminate\Contracts\Container\BindingResolutionException;

/**
 * There is no virus scanner on purpose, unlike one which cannot be created.
 *
 * @internal
 */
final class NoVirusScanner extends BindingResolutionException
{
    public function __construct()
    {
        parent::__construct('There is no virus scanner: set CLAMAV_ADDRESS, bind your own VirusScanner, or decide against a scan with withoutVirusScan().');
    }
}
