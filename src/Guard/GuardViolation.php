<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Guard;

/**
 * Messages never contain the rejected value.
 */
final class GuardViolation extends \InvalidArgumentException
{
}
