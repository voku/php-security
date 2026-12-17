<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Upload;

/**
 * The application translates the reason into a message for its users.
 */
enum UploadRejection: string
{
    case Malformed = 'malformed';
    case NoFile = 'no_file';
    case Incomplete = 'incomplete';
    case ServerError = 'server_error';
    case Empty = 'empty';
    case TooLarge = 'too_large';
    case NameNotAllowed = 'name_not_allowed';
    case TypeNotAllowed = 'type_not_allowed';
    case ExtensionNotAllowed = 'extension_not_allowed';
    case Infected = 'infected';
}
