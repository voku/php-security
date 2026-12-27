<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Request;

use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamInterface;
use Psr\Http\Message\UploadedFileInterface;
use Symfony\Component\HttpFoundation\File\UploadedFile;
use Symfony\Component\HttpFoundation\Request;
use voku\PhpSecurity\Detection\InputSource;

/**
 * Snapshot of the inspectable parts of a request. Of an uploaded file, the name and the media type which the client sent
 * are part of it, its *contents* are not.
 */
final readonly class RequestInput
{
    /**
     * Cookies are a part of their own, and credentials may look like anything (like the password fields of a body).
     */
    private const array SKIPPED_HEADERS = ['Cookie', 'Authorization', 'Proxy-Authorization'];

    /**
     * Symfony adds the credentials of "Authorization" to the headers a second time, in clear. A client can also send headers with these names.
     */
    private const array SYMFONY_CREDENTIALS = [
        'Php-Auth-User' => 'HTTP_PHP_AUTH_USER',
        'Php-Auth-Pw' => 'HTTP_PHP_AUTH_PW',
        'Php-Auth-Digest' => 'HTTP_PHP_AUTH_DIGEST',
    ];

    private const int MAX_JSON_BYTES = 524_288;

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
        return self::readGlobals($parsedBody, null, self::MAX_JSON_BYTES);
    }

    /**
     * @param array<array-key, mixed>|null $parsedBody
     * @param int<1, max>                  $maxJsonBytes
     */
    private static function readGlobals(?array $parsedBody, ?string $rawBody, int $maxJsonBytes): self
    {
        $headers = [];
        foreach ($_SERVER as $key => $value) {
            if (\is_string($key) && \is_string($value) && (\str_starts_with($key, 'HTTP_') || $key === 'CONTENT_TYPE')) {
                $headers[self::headerName(\strtr(\substr($key, $key === 'CONTENT_TYPE' ? 0 : 5), '_', '-'))] = $value;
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

        $isForm = self::isFormContentType(\is_string($contentType) ? $contentType : '');
        [$jsonInForm, $isTooLong] = $parsedBody === null && $isForm
            ? self::jsonInForm($rawBody ?? self::readInput($maxJsonBytes), $maxJsonBytes)
            : [[], false];

        return new self(
            [
                [InputSource::Path, [self::decodePath(\is_string($uri) ? $uri : '')]],
                [InputSource::Query, $_GET],
                [InputSource::Body, $parsedBody ?? $_POST],
                [InputSource::Cookie, $_COOKIE],
                [InputSource::Header, \array_diff_key($headers, \array_flip(self::SKIPPED_HEADERS))],
                [InputSource::FileName, $fileNames],
                ...($jsonInForm === [] ? [] : [[InputSource::Body, $jsonInForm]]),
            ],
            $isTooLong || ($parsedBody === null && $_POST === [] && $jsonInForm === [] && $hasBody && (!$isForm || $_FILES === [])),
        );
    }

    /**
     * Convenience wrapper for global requests that also inspects JSON request bodies (e.g. REST APIs / webhooks)
     * without flagging valid JSON payloads as unparsed bodies.
     */
    public static function fromGlobalsWithJsonFallback(?string $rawBody = null, int $maxJsonBytes = self::MAX_JSON_BYTES): self
    {
        if ($maxJsonBytes < 1 || $maxJsonBytes === \PHP_INT_MAX) {
            throw new \InvalidArgumentException('The JSON body limit must be positive and below PHP_INT_MAX.');
        }

        $contentType = $_SERVER['CONTENT_TYPE'] ?? '';
        if ($_POST !== [] || !\is_string($contentType) || !self::isJsonContentType($contentType)) {
            return self::readGlobals(null, $rawBody, $maxJsonBytes);
        }

        $contentLength = $_SERVER['CONTENT_LENGTH'] ?? null;
        if (\is_numeric($contentLength) && (int) $contentLength > $maxJsonBytes) {
            $input = self::fromGlobals();

            return new self($input->parts, true);
        }

        $rawBody ??= self::readInput($maxJsonBytes);
        if ($rawBody !== null && $rawBody !== '' && \strlen($rawBody) <= $maxJsonBytes && \json_validate($rawBody)) {
            // also a single value like "text" or null, which is valid JSON
            return self::fromGlobals((array) \json_decode($rawBody, true));
        }

        $input = self::fromGlobals();

        return new self($input->parts, $input->hasUnparsedBody || $rawBody === null || $rawBody !== '');
    }

    public static function fromPsr7(ServerRequestInterface $request): self
    {
        $headers = [];
        foreach (\array_keys($request->getHeaders()) as $name) {
            $headers[self::headerName((string) $name)] = $request->getHeaderLine((string) $name);
        }

        $parsedBody = $request->getParsedBody();
        [$jsonInForm, $isTooLong] = !\is_object($parsedBody) && self::isFormContentType($request->getHeaderLine('Content-Type'))
            ? self::jsonInForm(self::readStart($request->getBody(), self::MAX_JSON_BYTES + 1), self::MAX_JSON_BYTES)
            : [[], false];
        if ($jsonInForm === $parsedBody) {
            // the application has already decoded it: twice would need twice of the limits
            $jsonInForm = [];
        }

        // Without a parser for the content type, it depends on the PSR-7 library if this is null or an empty array.
        // (but a form which only has files is parsed)
        $hasUnparsedBody = $jsonInForm === [] && ($parsedBody === null
            || ($parsedBody === [] && ($request->getUploadedFiles() === [] || !self::isFormContentType($request->getHeaderLine('Content-Type')))));
        if ($hasUnparsedBody) {
            $body = $request->getBody();
            $hasUnparsedBody = $body->getSize() !== 0;
            if ($hasUnparsedBody) {
                // Many libraries do not know the size of "php://input", also if a GET request has no body, and a header
                // cannot establish that it is empty: look at the start of the body, and leave it as it was.
                $start = self::readStart($body, 64);
                if ($start !== null) {
                    $isEmptyJson = $parsedBody === [] && \strlen($start) < 64 && \json_decode($start, true) === [];
                    $hasUnparsedBody = $start !== '' && !$isEmptyJson;
                }
            }
        }

        return new self(
            [
                [InputSource::Path, [\rawurldecode($request->getUri()->getPath())]],
                [InputSource::Query, $request->getQueryParams()],
                // an object body is kept as one value, the inspection decides whether it supports the type
                [InputSource::Body, \is_object($parsedBody) ? self::objectToArray($parsedBody) : ($parsedBody ?? [])],
                [InputSource::Cookie, $request->getCookieParams()],
                [InputSource::Header, \array_diff_key($headers, \array_flip(self::SKIPPED_HEADERS))],
                [InputSource::FileName, self::psr7FileNames($request->getUploadedFiles())],
                ...($jsonInForm === [] ? [] : [[InputSource::Body, $jsonInForm]]),
            ],
            $isTooLong || $hasUnparsedBody,
        );
    }

    /**
     * For Symfony and Laravel. The request is not changed, and of a body which is neither a form nor JSON, only the first byte is read.
     * If you created the request with a stream of your own as the body, the stream itself stands somewhere else afterwards.
     *
     * @param int $maxJsonBytes a longer JSON body counts as unparsed, unless the framework has already decoded it (as Laravel does)
     */
    public static function fromHttpFoundation(Request $request, int $maxJsonBytes = self::MAX_JSON_BYTES): self
    {
        if ($maxJsonBytes < 1 || $maxJsonBytes === \PHP_INT_MAX) {
            throw new \InvalidArgumentException('The JSON body limit must be positive and below PHP_INT_MAX.');
        }

        $headers = [];
        foreach ($request->headers->all() as $name => $values) {
            $headers[self::headerName($name)] = \implode(', ', $values);
        }

        $hasCredentials = $request->headers->has('Authorization') || $request->server->has('PHP_AUTH_USER') || $request->server->has('PHP_AUTH_DIGEST');
        foreach (self::SYMFONY_CREDENTIALS as $name => $key) {
            if ($hasCredentials && $request->server->get($key) !== $request->headers->get($name)) {
                unset($headers[$name]);
            }
        }

        $body = $request->request->all();
        $contentType = $request->headers->get('Content-Type') ?? '';
        [$jsonInForm, $hasUnparsedBody] = self::isFormContentType($contentType)
            ? self::jsonInForm((string) \stream_get_contents($request->getContent(true), $maxJsonBytes + 1), $maxJsonBytes)
            : [[], false];
        if ($jsonInForm === $body) {
            $jsonInForm = [];
        }
        if ($body === [] && $jsonInForm === [] && !$hasUnparsedBody) {
            $isJson = self::isJsonContentType($contentType);
            $raw = \stream_get_contents($request->getContent(true), $isJson ? $maxJsonBytes + 1 : 1);
            if ($isJson && $raw !== false && \strlen($raw) <= $maxJsonBytes && \json_validate($raw)) {
                // also a single value like "text" or null, which is valid JSON
                $body = (array) \json_decode($raw, true);
            } else {
                $contentLength = $request->headers->get('Content-Length');
                $hasBody = $raw !== '' // also if it could not be read
                    || (\is_numeric($contentLength) && (int) $contentLength > 0)
                    || \str_contains(\strtolower($request->headers->get('Transfer-Encoding') ?? ''), 'chunked');
                $hasUnparsedBody = $hasBody
                    && (!self::isFormContentType($contentType) || $request->files->count() === 0)
                    && !($raw === '' && self::isEmptyMultipart($contentType, $contentLength));
            }
        }

        return new self(
            [
                [InputSource::Path, [self::decodePath($request->getRequestUri())]],
                [InputSource::Query, $request->query->all()],
                [InputSource::Body, $body],
                [InputSource::Cookie, $request->cookies->all()],
                [InputSource::Header, \array_diff_key($headers, \array_flip(self::SKIPPED_HEADERS))],
                [InputSource::FileName, self::symfonyFileNames($request->files->all())],
                ...($jsonInForm === [] ? [] : [[InputSource::Body, $jsonInForm]]),
            ],
            $hasUnparsedBody,
        );
    }

    /**
     * For a route with a body which nobody can inspect, e.g. an upload of raw or encrypted bytes: without this, every such request would
     * be reported as "incomplete". The rest of the request is still inspected.
     */
    public function withoutBody(): self
    {
        return new self(\array_values(\array_filter(
            $this->parts,
            static fn (array $part): bool => $part[0] !== InputSource::Body,
        )));
    }

    /**
     * PHP reads {"a[b]":1,"c":2} as a form with one odd field, drops the rest, and makes nothing of a list such as [{"c":2}]. But an
     * application which decodes the body itself (or with $request->json() of Laravel) still gets all of it.
     *
     * @return array{array<array-key, mixed>, bool} the JSON, and whether there is too much of it
     */
    private static function jsonInForm(?string $raw, int $maxJsonBytes): array
    {
        // '' = only spaces in the part which was read, but there can be JSON behind it
        if ($raw === null || !\in_array($raw[\strspn($raw, " \t\n\r\v\f")] ?? '', ['{', '[', ''], true)) {
            return [[], false];
        }
        if (\strlen($raw) > $maxJsonBytes) {
            return [[], true];
        }
        $decoded = \json_decode($raw, true);

        return [\is_array($decoded) ? $decoded : [], false];
    }

    /**
     * At most one byte more than allowed, so that a longer body can be recognized.
     *
     * @param int<1, max> $maxJsonBytes
     */
    private static function readInput(int $maxJsonBytes): ?string
    {
        $raw = \file_get_contents('php://input', length: $maxJsonBytes + 1);

        return \is_string($raw) ? $raw : null;
    }

    /**
     * The start of a body, which is left as it was. null = it cannot be read (again).
     */
    private static function readStart(StreamInterface $body, int $bytes): ?string
    {
        if (!$body->isSeekable()) {
            return null;
        }
        try {
            $position = $body->tell();
            try {
                $body->rewind();
                $start = '';
                while (\strlen($start) < $bytes && ($chunk = $body->read($bytes - \strlen($start))) !== '') {
                    $start .= $chunk;
                }
            } finally {
                $body->seek($position);
            }

            return $start;
        } catch (\RuntimeException) {
            return null;
        }
    }

    /**
     * One spelling for the reports and the exclusions: "User-Agent" for "HTTP_USER_AGENT" and "user-agent".
     *
     * @param int|string $name a header may be called "123", and PHP makes an integer of such an array key
     */
    private static function headerName(int|string $name): string
    {
        return \ucwords(\strtolower((string) $name), '-');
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
     * A form whose only field is a file input without a file: PHP has read it, and there is nothing in it. Only if it is larger than PHP
     * accepts, something was left out.
     */
    private static function isEmptyMultipart(string $contentType, ?string $contentLength): bool
    {
        if (\strtolower(\trim(\explode(';', $contentType, 2)[0])) !== 'multipart/form-data' || !\is_numeric($contentLength)) {
            return false;
        }
        $limit = \ini_parse_quantity((string) \ini_get('post_max_size'));

        return $limit <= 0 || (int) $contentLength <= $limit;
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

    /**
     * @param array<array-key, mixed> $files
     *
     * @return array<array-key, mixed>
     */
    private static function symfonyFileNames(array $files): array
    {
        $names = [];
        foreach ($files as $field => $file) {
            if ($file instanceof UploadedFile) {
                // the path is the name as it was sent, getClientOriginalName() is only the part behind the last slash
                $names[$field] = ['name' => $file->getClientOriginalPath(), 'type' => $file->getClientMimeType()];
            } elseif (\is_array($file)) {
                $names[$field] = self::symfonyFileNames($file);
            }
        }

        return $names;
    }
}
