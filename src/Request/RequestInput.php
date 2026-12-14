<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Request;

use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\UploadedFileInterface;
use voku\PhpSecurity\Detection\InputSource;

/**
 * Snapshot of the inspectable parts of a request. Of an uploaded file, the name and the media type which the client sent
 * are part of it, its *contents* are not.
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
        $transferEncoding = $_SERVER['HTTP_TRANSFER_ENCODING'] ?? '';
        $hasBody = (\is_numeric($contentLength) && (int) $contentLength > 0)
            || (\is_string($transferEncoding) && \str_contains(\strtolower($transferEncoding), 'chunked'));

        $fileNames = [];
        foreach ($_FILES as $field => $file) {
            if (\is_array($file)) {
                // "type" is the media type which the client sent, PHP does not check it
                $fileNames[$field] = ['name' => $file['name'] ?? '', 'full_path' => $file['full_path'] ?? '', 'type' => $file['type'] ?? ''];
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
                && $hasBody
                && (!self::isFormContentType(\is_string($contentType) ? $contentType : '') || $_FILES === []),
        );
    }

    /**
     * Convenience wrapper for global requests that also inspects JSON request bodies (e.g. REST APIs / webhooks)
     * without flagging valid JSON payloads as unparsed bodies.
     */
    public static function fromGlobalsWithJsonFallback(?string $rawBody = null, int $maxJsonBytes = 524_288): self
    {
        if ($maxJsonBytes < 1 || $maxJsonBytes === \PHP_INT_MAX) {
            throw new \InvalidArgumentException('The JSON body limit must be positive and below PHP_INT_MAX.');
        }

        $contentType = $_SERVER['CONTENT_TYPE'] ?? '';
        if ($_POST !== [] || !\is_string($contentType) || !self::isJsonContentType($contentType)) {
            return self::fromGlobals();
        }

        $contentLength = $_SERVER['CONTENT_LENGTH'] ?? null;
        if (\is_numeric($contentLength) && (int) $contentLength > $maxJsonBytes) {
            $input = self::fromGlobals();

            return new self($input->parts, true);
        }

        if ($rawBody === null) {
            $raw = \file_get_contents('php://input', false, null, 0, $maxJsonBytes + 1);
            $rawBody = \is_string($raw) ? $raw : null;
        }
        if ($rawBody !== null && $rawBody !== '' && \strlen($rawBody) <= $maxJsonBytes && \json_validate($rawBody)) {
            $decoded = \json_decode($rawBody, true);
            if (\is_array($decoded)) {
                return self::fromGlobals($decoded);
            }
        }

        $input = self::fromGlobals();

        return new self($input->parts, $input->hasUnparsedBody || $rawBody === null || $rawBody !== '');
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
        $bodySize = $request->getBody()->getSize();
        // A header cannot establish that an unknown-size stream is empty.
        $hasBody = $bodySize === null || $bodySize > 0;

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
            $parsedBody === null && $hasBody,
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

    private static function isJsonContentType(string $contentType): bool
    {
        $type = \strtolower(\trim(\explode(';', $contentType, 2)[0]));

        return $type === 'application/json' || \str_ends_with($type, '+json');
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
                $names[$field] = ['name' => $file->getClientFilename(), 'type' => $file->getClientMediaType()];
            } elseif (\is_array($file)) {
                $names[$field] = self::psr7FileNames($file);
            }
        }

        return $names;
    }
}
