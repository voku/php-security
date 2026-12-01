<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Detection;

enum InspectionStatus: string
{
    /**
     * All given input was inspected by all rules.
     */
    case Complete = 'complete';

    /**
     * Some input was not inspected (limits, unparsed body, unsupported types).
     */
    case Incomplete = 'incomplete';

    /**
     * At least one rule failed (PCRE limit, exception, ...).
     */
    case Failed = 'failed';
}
