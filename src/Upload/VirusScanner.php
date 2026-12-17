<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Upload;

interface VirusScanner
{
    /**
     * @throws ScanFailed if there is no reliable result; never treat this as "clean"
     */
    public function scanFile(string $path): ScanResult;
}
