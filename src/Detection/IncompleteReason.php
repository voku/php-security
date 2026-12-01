<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Detection;

enum IncompleteReason: string
{
    case MaxDepth = 'max_depth';
    case MaxValues = 'max_values';
    case MaxValueBytes = 'max_value_bytes';
    case MaxTotalBytes = 'max_total_bytes';
    case UnsupportedType = 'unsupported_type';
    case UnparsedBody = 'unparsed_body';
}
