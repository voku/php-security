<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Detection;

enum InputSource: string
{
    case Query = 'query';
    case Body = 'body';
    case Cookie = 'cookie';
    case Header = 'header';
    case Path = 'path';
    case FileName = 'file_name';
    case Custom = 'custom';
}
