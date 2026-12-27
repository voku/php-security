<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\File\UploadedFile;
use Symfony\Component\HttpFoundation\Request;
use voku\PhpSecurity\Detection\IncompleteReason;
use voku\PhpSecurity\Detection\InputSource;
use voku\PhpSecurity\Detection\IntrusionDetector;
use voku\PhpSecurity\Request\RequestInput;
use voku\PhpSecurity\SecurityLevel;

final class HttpFoundationRequestTest extends TestCase
{
    #[DataProvider('provideRequests')]
    public function testEveryPartIsInspected(Request $request, InputSource $source): void
    {
        $result = IntrusionDetector::defaults()->inspectRequest(RequestInput::fromHttpFoundation($request));

        self::assertTrue($result->hasFindings());
        self::assertSame($source, $result->findings[0]->location->source);
    }

    /**
     * @return iterable<string, array{Request, InputSource}>
     */
    public static function provideRequests(): iterable
    {
        $attack = '1 or 1=1';
        $file = new UploadedFile(__FILE__, '../../x.php', 'image/png', \UPLOAD_ERR_OK, true);

        yield 'path' => [Request::create('/%2e%2e/%2e%2e/x'), InputSource::Path];
        yield 'query' => [Request::create('/', 'GET', ['q' => $attack]), InputSource::Query];
        yield 'form' => [Request::create('/', 'POST', ['q' => $attack]), InputSource::Body];
        yield 'json' => [self::json('{"a":{"q":"1 or 1=1"}}'), InputSource::Body];
        yield 'json which says it is a form' => [self::jsonAsForm('{"x[y]":1,"q":"1 or 1=1"}'), InputSource::Body];
        yield 'list which says it is a form' => [self::jsonAsForm(' [{"x[y]":1,"q":"1 or 1=1"}]'), InputSource::Body];
        yield 'json which is only a text' => [self::json('"1 or 1=1"'), InputSource::Body];
        yield 'cookie' => [Request::create('/', 'GET', [], ['q' => $attack]), InputSource::Cookie];
        yield 'header' => [Request::create('/', server: ['HTTP_USER_AGENT' => $attack]), InputSource::Header];
        yield 'file name' => [Request::create('/', 'POST', files: ['f' => [$file, null]]), InputSource::FileName];
        yield 'file type' => [
            Request::create('/', 'POST', files: ['f' => new UploadedFile(__FILE__, 'x.png', 'image/png"><script>alert(1)</script>', \UPLOAD_ERR_OK, true)]),
            InputSource::FileName,
        ];
    }

    #[DataProvider('provideBodies')]
    public function testABodyWhichIsNotInspectedIsReported(Request $request, bool $isUnparsed): void
    {
        self::assertSame($isUnparsed, RequestInput::fromHttpFoundation($request, maxJsonBytes: 20)->hasUnparsedBody);
    }

    /**
     * @return iterable<string, array{Request, bool}>
     */
    public static function provideBodies(): iterable
    {
        $file = new UploadedFile(__FILE__, 'x.php', null, \UPLOAD_ERR_OK, true);
        $form = ['CONTENT_TYPE' => 'multipart/form-data; boundary=x', 'CONTENT_LENGTH' => '100'];

        yield 'no body' => [Request::create('/'), false];
        yield 'empty form' => [Request::create('/', 'POST'), false];
        yield 'form' => [Request::create('/', 'POST', ['a' => 'b'], server: $form), false];
        yield 'form with only a file' => [Request::create('/', 'POST', files: ['f' => $file], server: $form), false];
        yield 'form whose file field is empty' => [Request::create('/', 'POST', server: $form), false];
        yield 'form which is larger than PHP accepts' => [Request::create('/', 'POST', server: ['CONTENT_LENGTH' => (string) \PHP_INT_MAX] + $form), true];
        yield 'multipart body which PHP did not read' => [self::json("--x\r\n", 'multipart/form-data; boundary=x'), true];
        yield 'long json which says it is a form' => [self::jsonAsForm('{"x[y]":1,"a":"' . \str_repeat('x', 20) . '"}'), true];
        yield 'empty json object' => [self::json('{}'), false];
        yield 'empty json list' => [self::json('[]'), false];
        yield 'json null' => [self::json('null'), false];
        yield 'json type without a body' => [self::json(''), false];
        yield 'json with a parameter' => [self::json('{"a":1}', 'Application/Problem+JSON; charset=utf-8'), false];
        yield 'broken json' => [self::json('{"a":'), true];
        yield 'long json' => [self::json('{"a":"' . \str_repeat('x', 20) . '"}'), true];
        yield 'json with another type' => [self::json('{"a":1}', 'text/plain; a=/json'), true];
        yield 'bytes' => [self::json("\x00\x01", 'application/octet-stream'), true];
        yield 'bytes without a type' => [self::json('x', ''), true];
        yield 'length of a body which is not readable' => [Request::create('/', 'POST', server: ['CONTENT_LENGTH' => '5']), true];
        yield 'chunked body which is not readable' => [Request::create('/', 'POST', server: ['HTTP_TRANSFER_ENCODING' => 'gzip, Chunked']), true];
    }

    /**
     * As Laravel does it: the decoded body replaces the form.
     */
    public function testAnAlreadyDecodedBodyIsUsed(): void
    {
        $request = self::json('{"q":"' . \str_repeat('x', 100) . ' or 1=1"}');
        $request->request->replace(['q' => '1 or 1=1']);
        $input = RequestInput::fromHttpFoundation($request, maxJsonBytes: 20);

        self::assertFalse($input->hasUnparsedBody);
        self::assertTrue(IntrusionDetector::defaults()->inspectRequest($input)->hasFindings());
    }

    public function testTheBodyIsStillReadableAfterwards(): void
    {
        foreach (['{"a":1}' => 'application/json', 'raw bytes' => 'application/octet-stream'] as $body => $type) {
            $request = self::json($body, $type);
            RequestInput::fromHttpFoundation($request);
            self::assertSame($body, $request->getContent());

            $stream = \fopen('php://memory', 'r+');
            self::assertIsResource($stream);
            \fwrite($stream, $body);
            $request = new Request(server: ['CONTENT_TYPE' => $type], content: $stream);
            RequestInput::fromHttpFoundation($request);
            self::assertSame($body, $request->getContent());
        }
    }

    public function testCredentialsAreNeverInspected(): void
    {
        $attack = '<script>alert(1)</script>';
        foreach ([
            ['PHP_AUTH_USER' => $attack, 'PHP_AUTH_PW' => $attack],
            ['HTTP_AUTHORIZATION' => 'Basic ' . \base64_encode($attack . ':' . $attack)],
            ['HTTP_AUTHORIZATION' => 'Digest ' . $attack],
            ['HTTP_PROXY_AUTHORIZATION' => $attack, 'HTTP_COOKIE' => 'a=' . $attack],
        ] as $server) {
            $input = RequestInput::fromHttpFoundation(Request::create('/', server: $server));
            self::assertTrue(IntrusionDetector::forLevel(SecurityLevel::Max)->inspectRequest($input)->isClean());
        }

        // the same names as an ordinary header, in the spelling of the other sources
        $result = IntrusionDetector::forLevel(SecurityLevel::Strict)
            ->inspectRequest(RequestInput::fromHttpFoundation(Request::create('/', server: ['HTTP_X_FORWARDED_HOST' => $attack])));
        self::assertSame('header.X-Forwarded-Host', $result->findings[0]->location->toLogString());
    }

    public function testAHeaderNameCanBeANumber(): void
    {
        $input = RequestInput::fromHttpFoundation(Request::create('/', server: ['HTTP_123' => '<script>alert(1)</script>']));
        $result = IntrusionDetector::forLevel(SecurityLevel::Strict)->inspectRequest($input);

        self::assertSame(['XSS-001'], $result->ruleIds());
    }

    /**
     * Credentials may look like anything and are not inspected, but a client can also send headers with the names which Symfony uses for them.
     */
    public function testCredentialsAreNotInspectedButHeadersWithTheirNamesAre(): void
    {
        $attack = '<script>alert(1)</script>';
        $basic = ['HTTP_AUTHORIZATION' => 'Basic ' . \base64_encode('user:' . $attack)];
        $names = static fn (array $server): array => \array_map(
            static fn ($finding): string => $finding->location->toLogString(),
            IntrusionDetector::forLevel(SecurityLevel::Strict)->inspectRequest(RequestInput::fromHttpFoundation(Request::create('/', server: $server)))->findings,
        );

        self::assertSame([], $names($basic));
        self::assertSame([], $names(['PHP_AUTH_USER' => 'user', 'PHP_AUTH_PW' => $attack]));
        self::assertSame(['header.Php-Auth-User'], $names(['HTTP_PHP_AUTH_USER' => $attack]));
        self::assertSame(['header.Php-Auth-User'], $names(['HTTP_PHP_AUTH_USER' => $attack, 'HTTP_AUTHORIZATION' => 'Bearer x']));
        self::assertSame(['header.Php-Auth-Digest'], $names(['HTTP_PHP_AUTH_DIGEST' => $attack] + $basic));
    }

    public function testWithoutBody(): void
    {
        $request = self::json("\x00", 'application/octet-stream');
        $request->query->set('q', '1 or 1=1');
        $detector = IntrusionDetector::defaults();

        $result = $detector->inspectRequest(RequestInput::fromHttpFoundation($request));
        self::assertSame([IncompleteReason::UnparsedBody], $result->incompleteReasons);

        $result = $detector->inspectRequest(RequestInput::fromHttpFoundation($request)->withoutBody());
        self::assertSame([], $result->incompleteReasons);
        self::assertSame(['SQL-001'], $result->ruleIds(), 'The rest of the request is still inspected.');

        $request = self::json('{"q":"1 or 1=1"}');
        self::assertTrue($detector->inspectRequest(RequestInput::fromHttpFoundation($request)->withoutBody())->isClean());
    }

    public function testTheLimitMustBePositive(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        RequestInput::fromHttpFoundation(Request::create('/'), 0);
    }

    /**
     * As PHP reads it: one odd field, and the rest is lost.
     */
    private static function jsonAsForm(string $body): Request
    {
        $request = self::json($body, 'application/x-www-form-urlencoded');
        \parse_str($body, $form); // as PHP does it
        foreach ($form as $name => $value) {
            $request->request->set((string) $name, $value);
        }

        return $request;
    }

    private static function json(string $body, string $type = 'application/json'): Request
    {
        return Request::create('/', 'POST', server: ['CONTENT_TYPE' => $type], content: $body);
    }
}
