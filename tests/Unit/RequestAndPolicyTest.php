<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Tests\Unit;

use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\ServerRequest;
use Nyholm\Psr7\Stream;
use Nyholm\Psr7\UploadedFile;
use PHPUnit\Framework\Attributes\BackupGlobals;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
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
        $request = (new ServerRequest('POST', 'https://example.test/'))->withBody($body);
        self::assertTrue(RequestInput::fromPsr7($request)->hasUnparsedBody);
        self::assertFalse(RequestInput::fromPsr7($request->withParsedBody(['field' => 'value']))->hasUnparsedBody);
        self::assertTrue(RequestInput::fromPsr7($request->withHeader('Content-Length', '0'))->hasUnparsedBody);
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
