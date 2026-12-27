<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Tests\Laravel;

use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Foundation\Exceptions\Handler;
use Illuminate\Foundation\Http\Kernel as HttpKernel;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\UploadedFile;
use Illuminate\Routing\Router;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Log;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use voku\PhpSecurity\Detection\Confidence;
use voku\PhpSecurity\Detection\InputSource;
use voku\PhpSecurity\Detection\Rule;
use voku\PhpSecurity\Detection\Severity;
use voku\PhpSecurity\Laravel\InspectRequest;
use voku\PhpSecurity\Laravel\RequestBlocked;
use voku\PhpSecurity\Report\SecurityReport;
use voku\PhpSecurity\Request\RequestInput;
use voku\PhpSecurity\SecurityMonitor;
use voku\PhpSecurity\SecurityProfile;

final class InspectRequestTest extends LaravelTestCase
{
    private const string ATTACK = '<script>alert(1)</script>';

    /** Two rules with high severity, so Standard blocks it. */
    private const string TWO_ATTACKS = '<script>alert(1)</script> 1 or 1=1';

    /** @var list<SecurityReport> */
    private array $reports = [];

    /**
     * @param Router $router
     */
    protected function defineRoutes($router): void
    {
        $router->group(['middleware' => InspectRequest::class], static function (Router $router): void {
            $router->any('articles/{article}', static function (Request $request): JsonResponse {
                $report = $request->attributes->get(SecurityReport::class);

                return new JsonResponse([
                    'input' => $request->all(),
                    'body' => \strlen($request->getContent()),
                    'decision' => $report instanceof SecurityReport ? $report->decision->value : null,
                ]);
            });
            $router->post('comments', static fn (): string => 'saved');
        });
        $router->any('open', static fn (): string => 'not inspected');
    }

    protected function setUp(): void
    {
        parent::setUp();
        Event::listen(function (SecurityReport $report): void {
            $this->reports[] = $report;
        });
    }

    private function report(): SecurityReport
    {
        self::assertCount(1, $this->reports, 'One report for one request.');

        return $this->reports[0];
    }

    /**
     * @return list<string>
     */
    private function locations(): array
    {
        return \array_map(static fn ($finding): string => $finding->location->toLogString(), $this->report()->result->findings);
    }

    public function testObservesWithoutChangingAnything(): void
    {
        $this->postJson('/articles/1?a=1', ['title' => self::TWO_ATTACKS])->assertOk()->assertExactJson([
            'input' => ['a' => '1', 'title' => self::TWO_ATTACKS],
            'body' => \strlen((string) \json_encode(['title' => self::TWO_ATTACKS])),
            'decision' => 'report',
        ]);
        self::assertSame(['body.title', 'body.title'], $this->locations());
        self::assertSame(['route' => 'POST articles/{article}'], $this->report()->context->attributes);
        self::assertNull($this->report()->context->clientIp);
    }

    public function testAnOrdinaryRequestIsNotReported(): void
    {
        $this->post('/articles/1', ['_token' => \str_repeat('a', 40), 'title' => 'Fish & Chips, 1 < 2'])->assertOk()->assertJsonPath('decision', 'allow');
        self::assertSame([], $this->reports);
    }

    /**
     * @param array<string, string> $server
     * @param array<string, mixed>  $parameters
     */
    #[DataProvider('provideInput')]
    public function testEveryInputOfTheClientIsInspected(string $location, string $uri, array $parameters = [], array $server = []): void
    {
        $this->configure(['level' => 'strict']);
        $this->call('POST', $uri, $parameters, server: $server)->assertForbidden();
        self::assertContains($location, $this->locations());
    }

    /**
     * @return iterable<string, array{0: string, 1: string, 2?: array<string, mixed>, 3?: array<string, string>}>
     */
    public static function provideInput(): iterable
    {
        yield 'path' => ['path.0', '/articles/' . \rawurlencode('<img src=x onerror=alert(1)>')];
        yield 'query' => ['query.q', '/articles/1?q=' . \rawurlencode(self::ATTACK)];
        yield 'form' => ['body.a.b', '/articles/1', ['a' => ['b' => self::ATTACK]]];
        yield 'user agent' => ['header.User-Agent', '/articles/1', [], ['HTTP_USER_AGENT' => self::ATTACK]];
        yield 'referer' => ['header.Referer', '/articles/1', [], ['HTTP_REFERER' => 'https://example.com/?q=' . self::ATTACK]];
        yield 'forwarded host' => ['header.X-Forwarded-Host', '/articles/1', [], ['HTTP_X_FORWARDED_HOST' => self::ATTACK]];
        yield 'language' => ['header.Accept-Language', '/articles/1', [], ['HTTP_ACCEPT_LANGUAGE' => self::ATTACK]];
        yield 'content type' => ['header.Content-Type', '/articles/1', [], ['CONTENT_TYPE' => 'text/plain; x=' . self::ATTACK]];
    }

    /**
     * INFO: with anti-xss 4.1, which Composer installs in Laravel without the alias, each of these takes seconds.
     */
    public function testCraftedInputDoesNotKeepTheInspectionBusy(): void
    {
        $this->configure(['level' => 'strict']);
        foreach (['data: ', '</style=', 'style=<%', '<onclick=', '%3Cstyle=', 'xlink:href=</'] as $part) {
            $start = \hrtime(true);
            $this->post('/articles/1', ['title' => \str_repeat($part, \intdiv(30_000, \strlen($part)))]);
            self::assertLessThan(1000, (\hrtime(true) - $start) / 1e6, $part);
        }
    }

    public function testNamesOfUploadedFilesAreInspected(): void
    {
        $this->configure(['level' => 'strict']);
        $this->post('/articles/1', ['photos' => [UploadedFile::fake()->create('<img src=x onerror=alert(1)>.jpg')]])->assertForbidden();
        self::assertContains('file_name.photos.0.name', $this->locations());
    }

    public function testABlockedRequestNeverReachesTheController(): void
    {
        $this->configure(['level' => 'standard']);

        $this->post('/articles/1', ['title' => self::ATTACK])->assertOk()->assertJsonPath('decision', 'report');
        $this->reports = [];

        $answer = $this->postJson('/articles/1', ['title' => self::TWO_ATTACKS])->assertForbidden()->assertJson(['message' => 'This request was blocked.'])->assertDontSee('XSS-001');
        self::assertStringContainsString('no-store', (string) $answer->headers->get('Cache-Control'));
        self::assertSame('block', $this->report()->decision->value);

        $this->postJson('/open', ['title' => self::TWO_ATTACKS])->assertOk();
    }

    public function testABlockedRequestIsNoErrorOfTheApplication(): void
    {
        $this->configure(['level' => 'standard', 'log_channel' => false]);
        Log::spy()->shouldNotReceive('error');
        $handler = $this->laravel()->make(ExceptionHandler::class);
        self::assertInstanceOf(Handler::class, $handler);
        $handler->renderable(static fn (RequestBlocked $blocked): JsonResponse => new JsonResponse(['reference' => $blocked->report->id], 418));

        $this->postJson('/articles/1', ['title' => self::TWO_ATTACKS])->assertStatus(418)->assertExactJson(['reference' => $this->report()->id]);
    }

    public function testWorksAsGlobalMiddleware(): void
    {
        $this->configure(['level' => 'standard']);
        $kernel = $this->laravel()->make(Kernel::class);
        self::assertInstanceOf(HttpKernel::class, $kernel);
        $kernel->pushMiddleware(InspectRequest::class);

        $this->postJson('/open', ['title' => self::TWO_ATTACKS])->assertForbidden();
        self::assertSame([], $this->report()->context->attributes, 'The route is not known yet.');
        $this->get('/nowhere?q=' . \rawurlencode(self::TWO_ATTACKS))->assertForbidden();
    }

    public function testAPreviewOnlyReports(): void
    {
        $this->configure(['level' => 'standard', 'preview' => 'strict']);
        $this->post('/articles/1', ['title' => self::ATTACK])->assertOk();

        self::assertSame('report', $this->report()->decision->value);
        self::assertSame('block', $this->report()->previewDecision?->value);
    }

    public function testExclusionsAreOnlyForTheirFieldRuleSourceAndPath(): void
    {
        $this->configure(['exclusions' => [
            ['field' => 'html', 'rules' => ['XSS-001'], 'source' => 'body', 'paths' => ['articles/*']],
            ['field' => 'items.*.code'],
        ]]);

        $this->postJson('/articles/1', ['html' => self::ATTACK, 'items' => [['code' => self::TWO_ATTACKS]]])->assertJsonPath('decision', 'allow');
        self::assertSame([], $this->reports);

        $this->postJson('/articles/1?html=' . \rawurlencode(self::ATTACK), ['html' => self::TWO_ATTACKS, 'title' => self::ATTACK, 'items' => ['code' => self::ATTACK]]);
        self::assertEqualsCanonicalizing(['query.html', 'body.html', 'body.title', 'body.items.code'], $this->locations());

        $this->reports = [];
        $this->postJson('/comments', ['html' => self::ATTACK]);
        self::assertSame(['body.html'], $this->locations(), 'The path belongs to the exclusion.');
    }

    public function testAnOpaqueBodyIsNotReportedAsIncomplete(): void
    {
        $upload = fn (string $uri) => $this->call('PUT', $uri, server: ['CONTENT_TYPE' => 'application/octet-stream'], content: "\x00" . self::TWO_ATTACKS);

        $upload('/articles/1')->assertOk();
        self::assertSame(['unparsed_body'], $this->report()->toArray()['incomplete_reasons']);

        $this->reports = [];
        $this->configure(['level' => 'max', 'opaque_bodies' => ['articles/*']]);
        $upload('/articles/1')->assertOk()->assertJsonPath('body', 1 + \strlen(self::TWO_ATTACKS));
        self::assertSame([], $this->reports);

        $upload('/articles/1?q=' . \rawurlencode(self::ATTACK))->assertForbidden();
    }

    public function testLimits(): void
    {
        $this->configure(['level' => 'strict', 'limits' => ['value_bytes' => 100]]);
        $this->postJson('/articles/1', ['title' => \str_repeat('x', 101)])->assertForbidden();
        self::assertSame([], $this->report()->result->findings);

        $this->configure(['limits' => ['value_bytes' => 101]]);
        $this->postJson('/articles/1', ['title' => \str_repeat('x', 101)])->assertOk();
    }

    public function testReportsGoToTheChosenChannelWithoutTheInput(): void
    {
        $log = \sys_get_temp_dir() . '/php-security-' . \bin2hex(\random_bytes(8)) . '.log';
        $this->laravel()->make(Repository::class)->set('logging.channels.security', ['driver' => 'single', 'path' => $log]);
        $this->configure(['log_channel' => 'security', 'report_client_ip' => true]);

        $this->withServerVariables(['REMOTE_ADDR' => '192.0.2.7'])->post('/articles/secret-id', ['title' => self::ATTACK . 'secret-text'])->assertOk();

        $written = (string) \file_get_contents($log);
        \unlink($log);
        self::assertStringContainsString('NOTICE: Security inspection: ', $written);
        self::assertStringContainsString('192.0.2.7', $written);
        self::assertStringContainsString('body.title', $written);
        self::assertStringNotContainsString('secret', $written);
    }

    public function testAnApplicationCanAddItsOwnRules(): void
    {
        $this->laravel()->extend(SecurityProfile::class, static fn (SecurityProfile $profile): SecurityProfile => $profile->withAddedRules([
            new class () implements Rule {
                public function id(): string
                {
                    return 'APP-001';
                }

                public function severity(): Severity
                {
                    return Severity::High;
                }

                public function confidence(): Confidence
                {
                    return Confidence::Deterministic;
                }

                public function matches(string $value): bool
                {
                    return \str_contains($value, 'forbidden word');
                }
            },
        ]));

        $this->post('/articles/1', ['title' => 'a forbidden word'])->assertOk();
        self::assertSame(['APP-001'], $this->report()->result->ruleIds());

        // the same setup for input which is not part of a request
        $input = new RequestInput([[InputSource::Custom, ['a forbidden word']]]);
        self::assertSame(['APP-001'], $this->laravel()->make(SecurityMonitor::class)->inspectRequest($input)->result->ruleIds());
    }

    /**
     * @param array<string, mixed> $only
     */
    #[TestWith([['rules' => ['XSS-001']]])]
    #[TestWith([['source' => 'cookie']])]
    #[TestWith([['paths' => ['admin/*']]])]
    public function testEverythingCanBeExcludedFromAPart(array $only): void
    {
        $this->configure(['exclusions' => [['field' => '**'] + $only]]);

        $this->get('/articles/1?q=' . \urlencode('1 UNION SELECT password FROM users'))->assertOk();
        self::assertNotSame([], $this->locations());
    }

    /**
     * @param array<string, mixed> $options
     */
    #[DataProvider('provideMistakes')]
    public function testAMistakeInTheConfigurationIsNotIgnored(array $options, string $message): void
    {
        $this->withoutExceptionHandling();
        $this->configure($options);

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage($message);
        $this->get('/articles/1');
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string}>
     */
    public static function provideMistakes(): iterable
    {
        yield 'level' => [['level' => 'hard'], 'Unknown security level "hard"'];
        yield 'level without a value' => [['level' => null], '"level" must be a text'];
        yield 'level as boolean' => [['level' => true], '"level" must be a text'];
        yield 'unknown option' => [['exclusion' => []], 'not "exclusion"'];
        // without the check, this would exclude every rule
        yield 'unknown key of an exclusion' => [['exclusions' => [['field' => 'html', 'rule' => 'XSS-001']]], 'not "rule"'];
        yield 'rules as text' => [['exclusions' => [['field' => 'html', 'rules' => 'XSS-001']]], '"exclusions: rules" must be a list'];
        yield 'rules without a value' => [['exclusions' => [['field' => 'html', 'rules' => null]]], '"exclusions: rules" must be a list'];
        yield 'source without a value' => [['exclusions' => [['field' => 'html', 'source' => null]]], '"exclusions: source" must be a text'];
        yield 'exclusion without a field' => [['exclusions' => [['rules' => ['XSS-001']]]], '"exclusions: field" must be a text'];
        yield 'exclusions without a list' => [['exclusions' => ['field' => 'html']], '"exclusions" must be a list'];
        yield 'source' => [['exclusions' => [['field' => 'html', 'source' => 'post']]], 'must be one of query, body'];
        yield 'paths' => [['exclusions' => [['field' => 'html', 'paths' => 'admin']]], '"exclusions: paths" must be a list'];
        yield 'path with a leading slash' => [['exclusions' => [['field' => 'html', 'paths' => ['/admin/*']]]], 'without a leading slash, not "/admin/*"'];
        yield 'opaque body with a leading slash' => [['opaque_bodies' => ['/webhook']], 'without a leading slash, not "/webhook"'];
        // both would exclude everything below "article" or everything at all
        yield 'everything below in the middle' => [['exclusions' => [['field' => 'article.**.html']]], '"**" only at the end'];
        yield 'everything below, but with a dot at the end' => [['exclusions' => [['field' => 'article.**.']]], '"**" only at the end'];
        yield 'everything below at the start' => [['exclusions' => [['field' => '**.html']]], '"**" only at the end'];
        yield 'everything at all' => [['exclusions' => [['field' => '**']]], '"**" only together with'];
        yield 'everything at all, with an empty list of rules' => [['exclusions' => [['field' => '**', 'rules' => []]]], '"**" only together with'];
        // these would exclude nothing
        yield 'two dots' => [['exclusions' => [['field' => 'items..code']]], 'without empty parts, not "items..code"'];
        yield 'dot at the start' => [['exclusions' => [['field' => '.items']]], 'without empty parts, not ".items"'];
        yield 'dot at the end' => [['exclusions' => [['field' => 'items.']]], 'without empty parts, not "items."'];
        yield 'opaque bodies' => [['opaque_bodies' => 'webhook'], '"opaque_bodies" must be a list'];
        yield 'limit' => [['limits' => ['depth' => 0]], '"limits.depth" must be a positive number'];
        yield 'client ip' => [['report_client_ip' => 'yes'], '"report_client_ip" must be true or false'];
        yield 'preview below the level' => [['level' => 'max', 'preview' => 'strict'], 'must be stricter'];
        yield 'scanner' => [['clamav' => ['address' => '/var/run/clamd.ctl']], 'must start with "unix://"'];
    }
}
