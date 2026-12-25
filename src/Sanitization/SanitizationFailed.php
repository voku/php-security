<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Sanitization;

/**
 * The text could not be sanitized. Do not use the original text as HTML: reject it, or show it as text with Escaper::html().
 */
final class SanitizationFailed extends \RuntimeException
{
}
