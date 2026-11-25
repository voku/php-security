<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Request;

use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\UploadedFileInterface;
use voku\PhpSecurity\Detection\InputSource;

/**
 * Snapshot of the inspectable parts of a request. Uploaded file *contents* are not part of it.
 */
final readonly class RequestInput
{
    private const array INSPECTED_HEADERS = ['User-Agent', 'Referer'];

    /**
     * @param list<array{InputSource, array<array-key, mixed>}> $parts
     * @param bool                                              $hasUnparsedBody there is a body, but it is not part of $parts
     */
    public function __construct(
        public array $parts,
        public bool $hasUnparsedBody = false,
    ) {
    }

    /**
     * @param array<array-key, mixed>|null $parsedBody pass decoded JSON etc., null = use $_POST
     */
    public static function fromGlobals(?array $parsedBody = null): self
    {
        $headers = [];
        foreach (self::INSPECTED_HEADERS as $name) {
            $value = $_SERVER['HTTP_' . \strtoupper(\str_replace('-', '_', $name))] ?? null;
            if (\is_string($value)) {
                $headers[$name] = $value;
            }
        }

        $uri = $_SERVER['REQUEST_URI'] ?? '';
        $contentLength = $_SERVER['CONTENT_LENGTH'] ?? 0;
        $contentType = $_SERVER['CONTENT_TYPE'] ?? '';

        $fileNames = [];
        foreach ($_FILES as $field => $file) {
            if (\is_array($file)) {
                $fileNames[$field] = ['name' => $file['name'] ?? '', 'full_path' => $file['full_path'] ?? ''];
            }
        }

        return new self(
            [
                [InputSource::Path, [self::decodePath(\is_string($uri) ? $uri : '')]],
                [InputSource::Query, $_GET],
                [InputSource::Body, $parsedBody ?? $_POST],
                [InputSource::Cookie, $_COOKIE],
                [InputSource::Header, $headers],
                [InputSource::FileName, $fileNames],
            ],
            $parsedBody === null
                && $_POST === []
                && \is_numeric($contentLength) && (int) $contentLength > 0
                && !self::isFormContentType(\is_string($contentType) ? $contentType : ''),
        );
    }

    public static function fromPsr7(ServerRequestInterface $request): self
    {
        $headers = [];
        foreach (self::INSPECTED_HEADERS as $name) {
            if ($request->hasHeader($name)) {
                $headers[$name] = $request->getHeaderLine($name);
            }
        }

        $parsedBody = $request->getParsedBody();
        $hasBody = $request->getBody()->getSize() ?? ((int) $request->getHeaderLine('Content-Length'));

        return new self(
            [
                [InputSource::Path, [\rawurldecode($request->getUri()->getPath())]],
                [InputSource::Query, $request->getQueryParams()],
                // an object body is kept as one value, the inspection decides whether it supports the type
                [InputSource::Body, \is_object($parsedBody) ? self::objectToArray($parsedBody) : ($parsedBody ?? [])],
                [InputSource::Cookie, $request->getCookieParams()],
                [InputSource::Header, $headers],
                [InputSource::FileName, self::psr7FileNames($request->getUploadedFiles())],
            ],
            $parsedBody === null && $hasBody > 0,
        );
    }

    private static function decodePath(string $uri): string
    {
        return \rawurldecode(\explode('?', $uri, 2)[0]);
    }

    private static function isFormContentType(string $contentType): bool
    {
        $type = \strtolower(\trim(\explode(';', $contentType, 2)[0]));

        return $type === 'application/x-www-form-urlencoded' || $type === 'multipart/form-data';
    }

    /**
     * @return array<array-key, mixed>
     */
    private static function objectToArray(object $body): array
    {
        return $body instanceof \stdClass ? \get_object_vars($body) : [$body];
    }

    /**
     * @param array<array-key, mixed> $files
     *
     * @return array<array-key, mixed>
     */
    private static function psr7FileNames(array $files): array
    {
        $names = [];
        foreach ($files as $field => $file) {
            if ($file instanceof UploadedFileInterface) {
                $names[$field] = $file->getClientFilename();
            } elseif (\is_array($file)) {
                $names[$field] = self::psr7FileNames($file);
            }
        }

        return $names;
    }
}
