<?php

declare(strict_types=1);

return [
    // SafeUpload, see voku\PhpSecurity\Upload\UploadRejection
    'malformed' => 'The :attribute must be an uploaded file.',
    'no_file' => 'No file was uploaded for :attribute.',
    'incomplete' => 'The file for :attribute did not arrive completely. Please try again.',
    'server_error' => 'The file for :attribute could not be stored. Please try again later.',
    'empty' => 'The file for :attribute is empty.',
    'too_large' => 'The file for :attribute must not be larger than :max.',
    'name_not_allowed' => 'The file name for :attribute contains characters which are not allowed.',
    'type_not_allowed' => 'The file for :attribute must be of the type :types.',
    'extension_not_allowed' => 'The file name for :attribute does not match its content.',
    'infected' => 'The virus scanner found malware in the file for :attribute.',
    'not_scanned' => 'The file for :attribute could not be scanned for viruses. Please try again later.',

    // PlainText
    'text' => 'The :attribute must be a text.',
    'invisible' => 'The :attribute contains invisible characters.',
    'single_line' => 'The :attribute must not contain line breaks or tabs.',
    'markup' => 'The :attribute must not contain HTML.',
];
