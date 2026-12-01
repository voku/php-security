<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Policy;

enum Decision: string
{
    case Allow = 'allow';
    case Report = 'report';
    case Block = 'block';
}
