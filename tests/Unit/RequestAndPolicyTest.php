<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Tests\Unit;

use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\ServerRequest;
use Nyholm\Psr7\Stream;
use Nyholm\Psr7\UploadedFile;
use PHPUnit\Framework\Attributes\BackupGlobals;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Symfony\Component\HttpFoundation\Request;
use voku\PhpSecurity\Detection\Exclusion;
use voku\PhpSecurity\Detection\IncompleteReason;
use voku\PhpSecurity\Detection\InputSource;
use voku\PhpSecurity\Detection\InspectionResult;
use voku\PhpSecurity\Detection\IntrusionDetector;
use voku\PhpSecurity\Http\SecurityMiddleware;
use voku\PhpSecurity\Policy\Decision;
use voku\PhpSecurity\Policy\Policy;
use voku\PhpSecurity\Report\ReportContext;
use voku\PhpSecurity\Report\SecurityReport;
use voku\PhpSecurity\Request\RequestInput;
use voku\PhpSecurity\SecurityLevel;
use voku\PhpSecurity\SecurityMonitor;
use voku\PhpSecurity\SecurityProfile;

final class RequestAndPolicyTest extends TestCase
{
    #[DataProvider('provideRequests')]
    public function testPsr7PartsAreInspected(ServerRequestInterface $request, InputSource $source): void
    {
        $result = IntrusionDetector::defaults()->inspectRequest(RequestInput::fromPsr7($request));

        self::assertTrue($result->hasFindings());
        self::assertSame($source, $result->findings[0]->location->source);
    }

    /**
     * @return iterable<string, array{ServerRequestInterface, InputSource}>
     */
    public static function provideRequests(): iterable
    {
        $request = new ServerRequest('POST', 'https://example.com/');
        $file = new UploadedFile(Stream::create(''), 0, \UPLOAD_ERR_OK, '../../x.php');

        yield 'path' => [new ServerRequest('GET', 'https://example.com/%2e%2e/%2e%2e/x'), InputSource::Path];
        yield 'query' => [$request->withQueryParams(['q' => '1 or 1=1']), InputSource::Query];
        yield 'body' => [$request->withParsedBody(['q' => '1 or 1=1']), InputSource::Body];
        yield 'object body' => [$request->withParsedBody((object) ['q' => '1 or 1=1']), InputSource::Body];
        yield 'cookie' => [$request->withCookieParams(['q' => '1 or 1=1']), InputSource::Cookie];
        yield 'header' => [$request->withHeader('User-Agent', '1 or 1=1'), InputSource::Header];
        yield 'file name' => [$request->withUploadedFiles(['f' => [$file]]), InputSource::FileName];
        yield 'file type' => [
            $request->withUploadedFiles(['f' => new UploadedFile(Stream::create(''), 0, \UPLOAD_ERR_OK, 'x.png', 'image/png"><script>alert(1)</script>')]),
            InputSource::FileName,
        ];
    }

    #[BackupGlobals(true)]
    public function testOtherHeadersAreInspectedFromTheStrictLevelOn(): void
    {
        $_GET = $_POST = $_COOKIE = $_FILES = [];
        $_SERVER['REQUEST_URI'] = '/';
        $_SERVER['HTTP_USER_AGENT'] = 'phpunit';
        $_SERVER['HTTP_X_HTTP_METHOD_OVERRIDE'] = '<script>alert(1)</script>';
        $_SERVER['CONTENT_TYPE'] = "text/plain' or 1=1 -- ";
        $_SERVER['HTTP_COOKIE'] = 'a=<script>alert(1)</script>';
        $_SERVER['HTTP_AUTHORIZATION'] = 'Basic <script>alert(1)</script>';
        $psr7 = new ServerRequest('GET', 'https://example.com/', [
            'user-agent' => 'phpunit',
            'x-http-method-override' => '<script>alert(1)</script>',
            'CONTENT-TYPE' => "text/plain' or 1=1 -- ",
            'Cookie' => 'a=<script>alert(1)</script>',
            'authorization' => 'Basic <script>alert(1)</script>',
        ]);

        foreach ([RequestInput::fromGlobals(), RequestInput::fromPsr7($psr7)] as $input) {
            $locations = static fn (IntrusionDetector $detector): array => \array_map(
                static fn ($finding): string => $finding->ruleId . ' ' . $finding->location->toLogString(),
                $detector->inspectRequest($input)->findings,
            );

            // cookies are inspected as their own part and credentials never
            self::assertEqualsCanonicalizing(
                ['XSS-001 header.X-Http-Method-Override', 'SQL-001 header.Content-Type'],
                $locations(IntrusionDetector::forLevel(SecurityLevel::Strict)),
            );
            self::assertSame([], $locations(IntrusionDetector::forLevel(SecurityLevel::Standard)));
            self::assertSame([], $locations(IntrusionDetector::defaults()));
            self::assertSame([], $locations(SecurityProfile::basic()->buildDetector()));
            self::assertCount(2, $locations(SecurityProfile::max()->buildDetector()));
            // your own selection
            self::assertSame(
                ['XSS-001 header.X-Http-Method-Override'],
                $locations(new IntrusionDetector(IntrusionDetector::defaultRules(), [Exclusion::headersExcept(['x-http-method-override'])])),
            );
        }

        // the headers which were always inspected
        $_SERVER['HTTP_REFERER'] = 'https://example.com/?q=<script>alert(1)</script>';
        self::assertTrue(IntrusionDetector::forLevel(SecurityLevel::Basic)->inspectRequest(RequestInput::fromGlobals())->isClean());
        self::assertSame(['XSS-001'], IntrusionDetector::forLevel(SecurityLevel::Standard)->inspectRequest(RequestInput::fromGlobals())->ruleIds());
    }

    public function testUsualHeadersAreCleanAtTheMaxLevel(): void
    {
        $request = new ServerRequest('POST', 'https://www.example.com/items?sort=name', [
            'Host' => 'www.example.com',
            'Connection' => 'keep-alive',
            'Cache-Control' => 'no-cache, no-store, must-revalidate',
            'Sec-Ch-Ua' => '"Chromium";v="131", "Google Chrome";v="131", "Not_A Brand";v="24"',
            'Sec-Ch-Ua-Mobile' => '?0',
            'Sec-Ch-Ua-Platform' => '"Windows"',
            'User-Agent' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
            'Accept' => 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7',
            'Sec-Fetch-Site' => 'same-origin',
            'Sec-Fetch-User' => '?1',
            'Referer' => 'https://www.example.com/search?q=shoes&page=2',
            'Accept-Encoding' => 'gzip, deflate, br, zstd',
            'Accept-Language' => 'de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7',
            'Priority' => 'u=0, i',
            'If-None-Match' => 'W/"5e8-19a2b3c4d5e"',
            'If-Modified-Since' => 'Mon, 14 Dec 2026 10:00:00 GMT',
            'Content-Type' => 'multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW',
            'Origin' => 'https://www.example.com',
            'Range' => 'bytes=0-1023',
            'X-Requested-With' => 'XMLHttpRequest',
            'X-Csrf-Token' => 'kP3vXh0Qm9o2Jw7yT5nB1cZ8uR4eL6aS0dF2gH3j',
            'X-Request-Id' => '4f1c2e7a-9b3d-4c8e-a1f0-6d5b7c9e2a10',
            'Traceparent' => '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
            'Baggage' => 'userId=alice,serverNode=DF%2028,isProduction=false',
            'X-Forwarded-For' => '203.0.113.7, 198.51.100.4',
            'Forwarded' => 'for=203.0.113.7;proto=https;by=198.51.100.4, for="[2001:db8::1]:4711"',
            'Via' => '1.1 varnish, 2.0 cloudfront.net (CloudFront)',
            'Cf-Visitor' => '{"scheme":"https"}',
            'X-Cloud-Trace-Context' => '105445aa7843bc8bf206b12000100000/1;o=1',
            'Hx-Current-Url' => 'https://example.com/items?sort=name&dir=asc',
            'Access-Control-Request-Headers' => 'content-type,x-requested-with',
            'Content-Disposition' => 'attachment; filename="report (final).pdf"',
            'Prefer' => 'return=representation; handling="strict"',
            'Authorization' => 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl',
            'Cookie' => 'session=abc; theme=dark',
        ]);
        $input = RequestInput::fromPsr7($request->withParsedBody([]));

        self::assertCount(33, $input->parts[4][1]);
        self::assertTrue(IntrusionDetector::forLevel(SecurityLevel::Max)->inspectRequest($input)->isClean());
    }

    public function testUsualMediaTypesOfUploadsAreClean(): void
    {
        $detector = IntrusionDetector::forLevel(SecurityLevel::Max);
        $types = [
            'image/png', 'image/svg+xml', 'text/html', 'text/plain; charset=utf-8', 'application/pdf', 'application/octet-stream',
            'application/vnd.openxmlformats-officedocument.wordprocessingml.document', 'application/x-php', 'text/javascript', '',
        ];
        foreach ($types as $type) {
            $files = ['f' => new UploadedFile(Stream::create(''), 0, \UPLOAD_ERR_OK, 'report.pdf', $type)];
            $request = (new ServerRequest('POST', 'https://example.com/'))->withParsedBody([])->withUploadedFiles($files);

            self::assertTrue($detector->inspectRequest(RequestInput::fromPsr7($request))->isClean(), $type);
        }
    }

    public function testUnparsedPsr7BodyIsNotClean(): void
    {
        $request = new ServerRequest('POST', 'https://example.com/', ['Content-Type' => 'application/json'], '{"q":"1 or 1=1"}');
        $result = IntrusionDetector::defaults()->inspectRequest(RequestInput::fromPsr7($request));

        self::assertSame([IncompleteReason::UnparsedBody], $result->incompleteReasons);
    }

    /**
     * @param array<array-key, mixed>|null $parsedBody
     */
    #[DataProvider('provideUnparsedPsr7Bodies')]
    public function testUnparsedPsr7BodyDependsOnTheContent(bool $expected, ?array $parsedBody, string $content, string $contentType = 'application/json'): void
    {
        $request = (new ServerRequest('POST', 'https://example.com/', ['Content-Type' => $contentType]))->withParsedBody($parsedBody);
        $unknownSize = $this->streamWithoutSize($content);

        self::assertSame($expected, RequestInput::fromPsr7($request->withBody(Stream::create($content)))->hasUnparsedBody);
        self::assertSame($expected, RequestInput::fromPsr7($request->withBody($unknownSize))->hasUnparsedBody);

        // the application can read the body as before, also if somebody has already read a part of it
        self::assertSame(0, $unknownSize->tell());
        $unknownSize->seek(\strlen($content));
        self::assertSame($expected, RequestInput::fromPsr7($request->withBody($unknownSize))->hasUnparsedBody);
        self::assertSame(\strlen($content), $unknownSize->tell());
    }

    /**
     * @return iterable<string, array{0: bool, 1: array<array-key, mixed>|null, 2: string, 3?: string}>
     */
    public static function provideUnparsedPsr7Bodies(): iterable
    {
        $json = '{"q":"1 or 1=1"}';
        yield 'not parsed, null' => [true, null, $json];
        yield 'not parsed, empty array' => [true, [], $json];
        yield 'not parsed, text' => [true, [], $json, 'text/plain'];
        yield 'not parsed, form' => [true, [], '&', 'application/x-www-form-urlencoded'];
        yield 'parsed' => [false, ['q' => '1 or 1=1'], $json];
        yield 'parsed, empty object' => [false, [], '{}'];
        yield 'parsed, empty list' => [false, [], " [ ]\n"];
        yield 'not parsed, empty object' => [true, null, '{}'];
        yield 'empty JSON in front of something else' => [true, [], '{}' . \str_repeat(' ', 62) . $json];
        yield 'only white space at the start' => [true, [], \str_repeat(' ', 64) . $json];
        yield 'no body, null' => [false, null, ''];
        yield 'no body, empty array' => [false, [], ''];
    }

    public function testFormWithOnlyFilesIsParsed(): void
    {
        $request = (new ServerRequest('POST', 'https://example.com/', ['Content-Type' => 'multipart/form-data; boundary=x'], '--x'))->withParsedBody([]);
        $files = ['f' => new UploadedFile(Stream::create(''), 0, \UPLOAD_ERR_OK, 'report.pdf', 'application/pdf')];

        self::assertFalse(RequestInput::fromPsr7($request->withUploadedFiles($files))->hasUnparsedBody);
        self::assertTrue(RequestInput::fromPsr7($request)->hasUnparsedBody);
        self::assertTrue(RequestInput::fromPsr7($request->withUploadedFiles($files)->withHeader('Content-Type', 'application/json'))->hasUnparsedBody);
    }

    public function testBodyWhichCannotBeReadIsUnparsed(): void
    {
        $file = \tempnam(\sys_get_temp_dir(), 'body');
        self::assertIsString($file);
        $handle = \fopen($file, 'w');
        self::assertIsResource($handle);
        \fwrite($handle, '{}');
        $request = (new ServerRequest('POST', 'https://example.com/'))->withParsedBody([]);

        self::assertTrue(RequestInput::fromPsr7($request->withBody(Stream::create($handle)))->hasUnparsedBody);
        \unlink($file);
    }

    public function testBodyWithReadErrorIsUnparsed(): void
    {
        $stream = $this->streamWithoutSize('{}', true);
        $stream->seek(1);
        $request = (new ServerRequest('POST', 'https://example.com/'))->withParsedBody([])->withBody($stream);

        self::assertTrue(RequestInput::fromPsr7($request)->hasUnparsedBody);
        self::assertSame(1, $stream->tell());
    }

    public function testUnknownBodyObjectIsNotClean(): void
    {
        $request = (new ServerRequest('POST', 'https://example.com/'))->withParsedBody(new \ArrayObject(['q' => '1 or 1=1']));
        $result = IntrusionDetector::defaults()->inspectRequest(RequestInput::fromPsr7($request));

        self::assertSame([IncompleteReason::UnsupportedType], $result->incompleteReasons);
    }

    #[BackupGlobals(true)]
    public function testGlobals(): void
    {
        $_SERVER['REQUEST_URI'] = '/ok?q=ignored';
        $_SERVER['HTTP_USER_AGENT'] = 'phpunit';
        $_GET = ['q' => '1 or 1=1'];
        $_POST = [];
        $_COOKIE = ['c' => "\0"];
        $_FILES = [
            'f' => ['name' => ['../../x'], 'full_path' => [''], 'tmp_name' => ['/tmp/x'], 'error' => [0], 'size' => [1]],
            'g' => ['name' => 'x.png', 'full_path' => 'x.png', 'type' => "image/png' or 1=1 -- ", 'tmp_name' => '/tmp/y', 'error' => 0, 'size' => 1],
        ];

        $result = IntrusionDetector::defaults()->inspectRequest(RequestInput::fromGlobals());
        $locations = \array_map(static fn ($finding): string => $finding->location->toLogString(), $result->findings);

        self::assertSame(['query.q', 'cookie.c', 'file_name.f.name.0', 'file_name.g.type'], $locations);
    }

    #[BackupGlobals(true)]
    public function testUnparsedBodyFromGlobals(): void
    {
        $_GET = $_POST = $_COOKIE = $_FILES = [];
        $_SERVER['CONTENT_LENGTH'] = '10';
        $_SERVER['CONTENT_TYPE'] = 'application/json';

        self::assertTrue(RequestInput::fromGlobals()->hasUnparsedBody);
        self::assertFalse(RequestInput::fromGlobals(['a' => 'b'])->hasUnparsedBody);

        $_SERVER['CONTENT_TYPE'] = 'multipart/form-data; boundary=x';
        self::assertTrue(RequestInput::fromGlobals()->hasUnparsedBody);
        $_FILES = ['upload' => ['name' => 'file.txt']];
        self::assertFalse(RequestInput::fromGlobals()->hasUnparsedBody);
        $_FILES = [];

        $_SERVER['CONTENT_TYPE'] = 'application/x-www-form-urlencoded; charset=UTF-8';
        self::assertTrue(RequestInput::fromGlobals()->hasUnparsedBody);
        $_POST = ['a' => 'b'];
        self::assertFalse(RequestInput::fromGlobals()->hasUnparsedBody);
    }

    /**
     * PHP reads the body as a form with one odd field or with nothing, but an application which decodes "php://input" itself gets all of it.
     */
    #[DataProvider('provideJsonWhichSaysItIsAForm')]
    #[BackupGlobals(true)]
    public function testJsonWhichSaysItIsAFormIsInspected(string $body): void
    {
        \parse_str($body, $form);
        self::assertStringNotContainsString('1 or 1=1', \serialize($form));

        $_GET = $_COOKIE = $_FILES = [];
        $_POST = $form;
        $_SERVER = ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/', 'CONTENT_TYPE' => 'application/x-www-form-urlencoded; charset=utf-8'];

        $stream = Stream::create($body);
        $stream->seek(3);
        $psr7 = (new ServerRequest('POST', '/', ['Content-Type' => $_SERVER['CONTENT_TYPE']], $stream))->withParsedBody($form);

        $inputs = [RequestInput::fromGlobalsWithJsonFallback($body), RequestInput::fromPsr7($psr7), RequestInput::fromPsr7($psr7->withParsedBody(null))];
        foreach ($inputs as $input) {
            self::assertFalse($input->hasUnparsedBody);
            $result = IntrusionDetector::defaults()->inspectRequest($input);
            self::assertSame(InputSource::Body, $result->findings[0]->location->source ?? null);
        }
        self::assertSame(3, $stream->tell());
        self::assertTrue(RequestInput::fromGlobalsWithJsonFallback($body, 10)->hasUnparsedBody);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideJsonWhichSaysItIsAForm(): iterable
    {
        yield 'object' => ['{"x[y]":1,"q":"1 or 1=1"}'];
        yield 'list' => [' [{"x[y]":1,"q":"1 or 1=1"}]'];
    }

    /**
     * The JSON starts behind the part of the body which is read: with only spaces there, nobody can know what follows.
     */
    #[BackupGlobals(true)]
    public function testSpacesDoNotHideJsonWhichSaysItIsAForm(): void
    {
        $_GET = $_COOKIE = $_FILES = [];
        $_SERVER = ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/', 'CONTENT_TYPE' => 'application/x-www-form-urlencoded'];

        foreach ([524_287, 524_288, 524_289, 600_000] as $spaces) {
            $body = \str_repeat(' ', $spaces) . '{"x[y]":1,"q":"1 or 1=1"}';
            \parse_str($body, $form);
            $_POST = $form;
            self::assertNotSame([], $form);

            $psr7 = (new ServerRequest('POST', '/', ['Content-Type' => $_SERVER['CONTENT_TYPE']], $body))->withParsedBody($form);
            $symfony = new Request([], $form, [], [], [], $_SERVER, $body);
            foreach ([RequestInput::fromGlobalsWithJsonFallback($body), RequestInput::fromPsr7($psr7), RequestInput::fromHttpFoundation($symfony)] as $input) {
                self::assertTrue($input->hasUnparsedBody, $spaces . ' spaces');
            }
        }

        // a few spaces are only an empty form
        $_POST = ['a' => 'b'];
        self::assertFalse(RequestInput::fromGlobalsWithJsonFallback(' ', 1)->hasUnparsedBody);
    }

    /**
     * @param list<mixed> $expected
     */
    #[TestWith(['null', []])]
    #[TestWith(['5', [5]])]
    #[TestWith(['"1 or 1=1"', ['1 or 1=1']])]
    #[TestWith([' [] ', []])]
    #[BackupGlobals(true)]
    public function testASingleJsonValueIsInspected(string $body, array $expected): void
    {
        $_GET = $_POST = $_COOKIE = $_FILES = [];
        $_SERVER = ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/', 'CONTENT_TYPE' => 'application/json', 'CONTENT_LENGTH' => (string) \strlen($body)];

        $input = RequestInput::fromGlobalsWithJsonFallback($body);
        self::assertFalse($input->hasUnparsedBody);
        self::assertContains([InputSource::Body, $expected], $input->parts);
    }

    #[BackupGlobals(true)]
    public function testUsualFormsAreInspectedOnce(): void
    {
        $_GET = $_COOKIE = $_FILES = [];
        $_POST = ['a' => '{"b":1}'];
        $_SERVER = ['REQUEST_URI' => '/', 'CONTENT_TYPE' => 'application/x-www-form-urlencoded'];
        $psr7 = new ServerRequest('POST', '/', ['Content-Type' => 'application/x-www-form-urlencoded'], 'a={"b":1}');

        foreach ([RequestInput::fromGlobalsWithJsonFallback('a={"b":1}', 3), RequestInput::fromPsr7($psr7->withParsedBody($_POST))] as $input) {
            self::assertFalse($input->hasUnparsedBody);
            self::assertCount(1, \array_filter($input->parts, static fn (array $part): bool => $part[0] === InputSource::Body));
        }
    }

    public function testJsonWhichTheApplicationHasDecodedItselfIsInspectedOnce(): void
    {
        $json = '{"x[y]":1,"q":"1 or 1=1"}';
        $form = ['Content-Type' => 'application/x-www-form-urlencoded'];
        $body = ['x[y]' => 1, 'q' => '1 or 1=1'];
        $symfony = Request::create('/', 'POST', server: ['CONTENT_TYPE' => $form['Content-Type']], content: $json);
        $symfony->request->replace($body);

        foreach ([RequestInput::fromPsr7((new ServerRequest('POST', '/', $form, $json))->withParsedBody($body)), RequestInput::fromHttpFoundation($symfony)] as $input) {
            self::assertFalse($input->hasUnparsedBody);
            self::assertSame([[InputSource::Body, $body]], \array_values(\array_filter($input->parts, static fn (array $part): bool => $part[0] === InputSource::Body)));
        }
    }

    public function testPolicyDetectOnlyNeverBlocks(): void
    {
        $detector = IntrusionDetector::defaults();
        $policy = Policy::detectOnly();

        self::assertSame(Decision::Allow, $policy->decide($detector->inspect('ok')));
        self::assertSame(Decision::Report, $policy->decide($detector->inspect("\0' or 1=1 <script>alert(1)</script>")));
    }

    public function testPolicyEnforce(): void
    {
        $detector = IntrusionDetector::defaults();
        $policy = Policy::enforce(threshold: 8);
        $incomplete = new InspectionResult([], [IncompleteReason::MaxDepth]);
        $failed = new InspectionResult([], [], ['SQL-001']);

        self::assertSame(Decision::Allow, $policy->decide($detector->inspect('ok')));
        self::assertSame(Decision::Report, $policy->decide($detector->inspect('1 or 1=1')));
        self::assertSame(Decision::Block, $policy->decide($detector->inspect(['1 or 1=1', '<script>alert(1)</script>'])));
        self::assertSame(Decision::Block, $policy->decide($detector->inspect("\0")));
        self::assertSame(Decision::Block, $policy->decide($incomplete));
        self::assertSame(Decision::Block, $policy->decide($failed));
        self::assertSame(Decision::Report, Policy::enforce(blockIncomplete: false)->decide($incomplete));
    }

    #[DataProvider('provideInvalidThresholds')]
    public function testPolicyEnforceThrowsOnInvalidThreshold(int $threshold): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('The threshold must be positive.');

        Policy::enforce(threshold: $threshold);
    }

    /**
     * @return iterable<string, array{int}>
     */
    public static function provideInvalidThresholds(): iterable
    {
        yield 'zero' => [0];
        yield 'negative' => [-1];
    }

    public function testPolicyEnforceWithCustomAlwaysBlockRuleIds(): void
    {
        $detector = IntrusionDetector::defaults();
        $policy = Policy::enforce(threshold: 50, alwaysBlockRuleIds: ['XSS-001']);

        // Score 4 is below threshold 50, but rule is in alwaysBlockRuleIds
        $result = $detector->inspect('<script>alert(1)</script>');
        self::assertSame(Decision::Block, $policy->decide($result));
    }

    public function testMiddlewarePassesTheUnchangedInput(): void
    {
        $request = (new ServerRequest('GET', 'https://example.com/'))->withQueryParams(['q' => '<script>alert(1)</script>']);
        $handler = $this->handler();

        $response = (new SecurityMiddleware(
            SecurityMonitor::detectOnly([]),
            new Psr17Factory(),
            static fn (ServerRequestInterface $request): ReportContext => new ReportContext(attributes: ['method' => $request->getMethod()]),
        ))->process($request, $handler);

        self::assertSame(200, $response->getStatusCode());
        self::assertNotNull($handler->request);
        self::assertSame(['q' => '<script>alert(1)</script>'], $handler->request->getQueryParams());

        $report = $handler->request->getAttribute(SecurityReport::class);
        self::assertInstanceOf(SecurityReport::class, $report);
        self::assertSame(Decision::Report, $report->decision);
        self::assertTrue($report->result->hasRule('XSS-001'));
        self::assertSame(['method' => 'GET'], $report->context->attributes);
    }

    public function testMiddlewareBlocksWithoutDetails(): void
    {
        $request = (new ServerRequest('GET', 'https://example.com/'))->withQueryParams(['q' => "\0"]);
        $handler = $this->handler();

        $response = (new SecurityMiddleware($this->enforcingMonitor(), new Psr17Factory()))->process($request, $handler);

        self::assertSame(403, $response->getStatusCode());
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertSame('', (string) $response->getBody());
        self::assertNull($handler->request);
    }

    public function testMiddlewareWithCustomBlockHandler(): void
    {
        $request = (new ServerRequest('GET', 'https://example.com/'))->withQueryParams(['q' => "\0"]);
        $handler = $this->handler();
        $blockHandler = $this->handler();

        (new SecurityMiddleware($this->enforcingMonitor(), $blockHandler))->process($request, $handler);

        self::assertNull($handler->request);
        self::assertNotNull($blockHandler->request);
        self::assertInstanceOf(SecurityReport::class, $blockHandler->request->getAttribute(SecurityReport::class));
    }

    public function testUnknownPsrStreamSizeIsIncompleteWithoutParsedBody(): void
    {
        $body = self::createStub(\Psr\Http\Message\StreamInterface::class);
        $body->method('getSize')->willReturn(null);
        // it can only be read once, so it is left for the application
        $body->method('isSeekable')->willReturn(false);
        $request = (new ServerRequest('POST', 'https://example.test/'))->withBody($body);
        self::assertTrue(RequestInput::fromPsr7($request)->hasUnparsedBody);
        self::assertFalse(RequestInput::fromPsr7($request->withParsedBody(['field' => 'value']))->hasUnparsedBody);
        self::assertTrue(RequestInput::fromPsr7($request->withHeader('Content-Length', '0'))->hasUnparsedBody);

        $body = self::createStub(\Psr\Http\Message\StreamInterface::class);
        $body->method('getSize')->willReturn(0);
        self::assertFalse(RequestInput::fromPsr7($request->withBody($body))->hasUnparsedBody);
    }

    /**
     * Like "php://input" in many PSR-7 libraries, and it returns less than requested.
     */
    private function streamWithoutSize(string $content, bool $failsAtTheEnd = false): StreamInterface
    {
        $stream = Stream::create($content);
        $stream->rewind();
        $mock = self::createStub(StreamInterface::class);
        $mock->method('getSize')->willReturn(null);
        $mock->method('isSeekable')->willReturn(true);
        $mock->method('tell')->willReturnCallback($stream->tell(...));
        $mock->method('seek')->willReturnCallback($stream->seek(...));
        $mock->method('rewind')->willReturnCallback($stream->rewind(...));
        $mock->method('read')->willReturnCallback(static function (int $length) use ($stream, $failsAtTheEnd): string {
            $chunk = $stream->read(\min($length, 5));

            return $chunk === '' && $failsAtTheEnd ? throw new \RuntimeException('Connection lost') : $chunk;
        });

        return $mock;
    }

    private function enforcingMonitor(): SecurityMonitor
    {
        return new SecurityMonitor(IntrusionDetector::defaults(), Policy::enforce());
    }

    private function handler(): RecordingHandler
    {
        return new RecordingHandler();
    }
}

final class RecordingHandler implements RequestHandlerInterface
{
    public ?ServerRequestInterface $request = null;

    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $this->request = $request;

        return (new Psr17Factory())->createResponse();
    }


}
