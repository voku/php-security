<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Upload;

/**
 * Checks one entry of $_FILES (CWE-434). Size and type are read from the file, not from the client's claims.
 *
 * A matching type is no proof that a file is harmless. Store uploads below a generated name outside of the document
 * root and deliver them with FileResponseHeaders.
 */
final readonly class UploadValidator
{
    /**
     * @var \Closure(string): bool
     */
    private \Closure $isUploadedFile;

    /**
     * @param non-empty-array<string, non-empty-list<string>> $allowedTypes   media type => extensions, e.g.
     *                                                                        ['image/jpeg' => ['jpg', 'jpeg']]
     * @param VirusScanner|null                               $scanner        null: uploads are not scanned
     * @param (\Closure(string): bool)|null                   $isUploadedFile only for tests and servers without
     *                                                                        is_uploaded_file() support
     */
    public function __construct(
        private array $allowedTypes,
        private int $maxBytes,
        private ?VirusScanner $scanner,
        ?\Closure $isUploadedFile = null,
    ) {
        if ($maxBytes < 1) {
            throw new \InvalidArgumentException('The maximum size must be positive.');
        }

        $this->isUploadedFile = $isUploadedFile ?? \is_uploaded_file(...);
    }

    /**
     * @param array<array-key, mixed> $file one file; split fields like "files[]" before
     *
     * @return UploadRejection|null null if the upload is accepted
     *
     * @throws ScanFailed if the upload could not be scanned; it must not be accepted then
     */
    public function validate(array $file): ?UploadRejection
    {
        $error = $file['error'] ?? null;
        $path = $file['tmp_name'] ?? null;
        $name = $file['name'] ?? null;
        if (!\is_int($error) || !\is_string($path) || !\is_string($name)) {
            return UploadRejection::Malformed;
        }

        if ($error !== \UPLOAD_ERR_OK) {
            return match ($error) {
                \UPLOAD_ERR_INI_SIZE, \UPLOAD_ERR_FORM_SIZE => UploadRejection::TooLarge,
                \UPLOAD_ERR_PARTIAL => UploadRejection::Incomplete,
                \UPLOAD_ERR_NO_FILE => UploadRejection::NoFile,
                default => UploadRejection::ServerError,
            };
        }

        if ($path === '' || !($this->isUploadedFile)($path)) {
            return UploadRejection::Malformed;
        }

        $size = @\filesize($path);
        if ($size === false) {
            return UploadRejection::ServerError;
        }
        if ($size === 0) {
            return UploadRejection::Empty;
        }
        if ($size > $this->maxBytes) {
            return UploadRejection::TooLarge;
        }

        // control characters, path separators and the ":" of NTFS streams
        if (\preg_match('~[\x00-\x1F\x7F/\\\\:]~', $name) !== 0) {
            return UploadRejection::NameNotAllowed;
        }

        $type = (new \finfo(\FILEINFO_MIME_TYPE))->file($path);
        if ($type === false || !isset($this->allowedTypes[$type])) {
            return UploadRejection::TypeNotAllowed;
        }

        $extension = \strtolower(\pathinfo($name, \PATHINFO_EXTENSION));
        if (!\in_array($extension, \array_map(\strtolower(...), $this->allowedTypes[$type]), true)) {
            return UploadRejection::ExtensionNotAllowed;
        }

        if ($this->scanner?->scanFile($path)->isInfected() === true) {
            return UploadRejection::Infected;
        }

        return null;
    }
}
