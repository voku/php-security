<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Tests\Unit;

use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\BackupGlobals;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Psr\Log\AbstractLogger;
use voku\PhpSecurity\Correlation\AnomalyTracker;
use voku\PhpSecurity\Correlation\CorrelatingPolicy;
use voku\PhpSecurity\Correlation\InMemoryStorage;
use voku\PhpSecurity\Detection\Confidence;
use voku\PhpSecurity\Detection\Exclusion;
use voku\PhpSecurity\Detection\FrameworkExclusions;
use voku\PhpSecurity\Detection\IncompleteReason;
use voku\PhpSecurity\Detection\InputLocation;
use voku\PhpSecurity\Detection\InputSource;
use voku\PhpSecurity\Detection\InspectionLimits;
use voku\PhpSecurity\Detection\InspectionResult;
use voku\PhpSecurity\Detection\IntrusionDetector;
use voku\PhpSecurity\Detection\Rule;
use voku\PhpSecurity\Detection\Rule\TemplateInjectionRule;
use voku\PhpSecurity\Detection\Rule\XssRule;
use voku\PhpSecurity\Detection\Severity;
use voku\PhpSecurity\Guard\GuardViolation;
use voku\PhpSecurity\Http\SecurityHeaders;
use voku\PhpSecurity\Http\SecurityMiddleware;
use voku\PhpSecurity\IntrusionDetectionSystem;
use voku\PhpSecurity\Policy\Decision;
use voku\PhpSecurity\Policy\Policy;
use voku\PhpSecurity\Report\CallbackReporter;
use voku\PhpSecurity\Report\PsrLogReporter;
use voku\PhpSecurity\Report\SecurityReport;
use voku\PhpSecurity\Request\RequestInput;
use voku\PhpSecurity\SecurityLevel;
use voku\PhpSecurity\SecurityProfile;

final class SecurityProfileAndHeadersTest extends TestCase
{
    #[DataProvider('provideValidLevelInputs')]
    public function testSecurityLevelFromInput(int|string $input, SecurityLevel $expected): void
    {
        self::assertSame($expected, SecurityLevel::fromInput($input));
    }

    /**
     * @return iterable<string, array{int|string, SecurityLevel}>
     */
    public static function provideValidLevelInputs(): iterable
    {
        yield 'int 0' => [0, SecurityLevel::Observe];
        yield 'int 1' => [1, SecurityLevel::Basic];
        yield 'int 2' => [2, SecurityLevel::Standard];
        yield 'int 3' => [3, SecurityLevel::Strict];
        yield 'int 4' => [4, SecurityLevel::Max];
        yield 'str observe' => ['observe', SecurityLevel::Observe];
        yield 'str log_only' => ['LOG_ONLY', SecurityLevel::Observe];
        yield 'str basic' => ['basic', SecurityLevel::Basic];
        yield 'str standard' => ['standard', SecurityLevel::Standard];
        yield 'str strict' => ['strict', SecurityLevel::Strict];
        yield 'str max' => ['max', SecurityLevel::Max];
    }

    public function testInvalidLevelThrows(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        SecurityLevel::fromInput(99);
    }

    public function testInvalidLevelStringThrows(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        SecurityLevel::fromInput('unknown');
    }

    public function testProgressiveStrictnessAcrossLevels(): void
    {
        $xssOnly = new RequestInput([[InputSource::Query, ['q' => '<script>alert(1)</script>']]]);
        $bidiOnly = new RequestInput([[InputSource::Query, ['q' => "abc\u{202E}def"]]]);
        $sqliAndXss = new RequestInput([[InputSource::Query, ['a' => "' or 1=1", 'b' => '<script>alert(1)</script>']]]);
        $incomplete = new InspectionResult([], [IncompleteReason::MaxDepth]);
        // a rule could not run, e.g. because of a PCRE limit
        $failed = new InspectionResult([], [], ['SQL-001']);

        // Level 0 (Observe): never blocks anything
        $observe = SecurityProfile::observe()->buildMonitor();
        self::assertSame(Decision::Report, $observe->inspectRequest($sqliAndXss)->decision);
        self::assertFalse($observe->handle($incomplete)->isBlocked());
        self::assertSame(Decision::Report, $observe->handle($failed)->decision);

        // Level 1 (Basic): ignores XSS heuristic, blocks SQLi? Single SQLi score=4 < 8 => Report; NUL byte blocks
        $basic = SecurityProfile::basic()->buildMonitor();
        self::assertSame(Decision::Allow, $basic->inspectRequest($xssOnly)->decision);
        self::assertSame(Decision::Block, $basic->inspectRequest(new RequestInput([[InputSource::Query, ['x' => "\0"]]]))->decision);
        self::assertSame(Decision::Report, $basic->handle($failed)->decision);

        // Level 2 (Standard): single XSS only reports (score 4 < 8), SQLi+XSS blocks (score 8), incomplete does not block,
        // but a failed rule does: big legitimate forms reach the limits, they do not break a rule
        $standard = SecurityProfile::standard()->buildMonitor();
        self::assertSame(Decision::Report, $standard->inspectRequest($xssOnly)->decision);
        self::assertSame(Decision::Block, $standard->inspectRequest($sqliAndXss)->decision);
        self::assertSame(Decision::Report, $standard->handle($incomplete)->decision);
        self::assertSame(Decision::Block, $standard->handle($failed)->decision);
        // a critical finding blocks alone (score 5 < 8), a high one (path traversal, 4) does not
        $command = new RequestInput([[InputSource::Query, ['host' => 'example.com; cat /etc/passwd']]]);
        self::assertSame(['CMD-001'], $standard->inspectRequest($command)->result->ruleIds());
        self::assertSame(Decision::Block, $standard->inspectRequest($command)->decision);
        self::assertSame(Decision::Report, $observe->inspectRequest($command)->decision);
        self::assertSame(Decision::Report, $standard->inspectRequest(new RequestInput([[InputSource::Query, ['file' => '../../etc/hosts']]]))->decision);

        // Level 3 (Strict): single High (XSS=4) blocks, incomplete blocks, Low (bidi=2) only reports
        $strict = SecurityProfile::strict()->buildMonitor();
        self::assertSame(Decision::Block, $strict->inspectRequest($xssOnly)->decision);
        self::assertSame(Decision::Block, $strict->handle($incomplete)->decision);
        self::assertSame(Decision::Block, $strict->handle($failed)->decision);
        $strictForBigForms = SecurityProfile::strict()->withBlockIncomplete(false)->buildMonitor();
        self::assertSame(Decision::Report, $strictForBigForms->handle($incomplete)->decision);
        self::assertSame(Decision::Block, $strictForBigForms->handle($failed)->decision);
        self::assertSame(Decision::Block, SecurityProfile::basic()->withBlockIncomplete(true)->buildMonitor()->handle($failed)->decision);
        self::assertSame(Decision::Report, $strict->inspectRequest($bidiOnly)->decision);

        // Level 4 (Max): even Low severity (bidi=2) blocks
        $max = SecurityProfile::max()->buildMonitor();
        self::assertSame(Decision::Block, $max->inspectRequest($bidiOnly)->decision);
    }

    public function testPreviewOfAStricterLevel(): void
    {
        /** @var \ArrayObject<int, SecurityReport> $reports */
        $reports = new \ArrayObject();
        $monitor = SecurityProfile::standard()
            ->withReporters([new CallbackReporter(static function (SecurityReport $report) use ($reports): void {
                $reports->append($report);
            })])
            ->withPreview(SecurityLevel::Strict)
            ->buildMonitor();
        $query = static fn (string $value): RequestInput => new RequestInput([[InputSource::Query, ['q' => $value]]]);

        // found by both levels: Standard only reports a single high finding, Strict would block it
        $report = $monitor->inspectRequest($query('<script>alert(1)</script>'));
        self::assertSame([Decision::Report, Decision::Block], [$report->decision, $report->previewDecision]);
        self::assertSame('block', $report->toArray()['preview_decision']);

        // a rule which only Strict has: nothing for Standard, but it is reported with the decision of Strict
        $report = $monitor->inspectRequest($query('{{7*7}}'));
        self::assertSame([Decision::Allow, Decision::Block], [$report->decision, $report->previewDecision]);
        self::assertSame(['SSTI-001'], $report->result->ruleIds());
        self::assertFalse($report->isBlocked());
        $report = $monitor->inspectRequest($query("abc\u{202E}def"));
        self::assertSame([Decision::Allow, Decision::Report], [$report->decision, $report->previewDecision]);

        // a header which only Strict inspects
        $report = $monitor->inspectRequest(new RequestInput([[InputSource::Header, ['X-Custom' => "' or 1=1 -- ", 'Referer' => 'https://example.com/']]]));
        self::assertSame([Decision::Allow, Decision::Block], [$report->decision, $report->previewDecision]);
        self::assertSame('header.X-Custom', $report->result->findings[0]->location->toLogString());
        self::assertCount(4, $reports);

        // blocked by Standard itself, and clean for both: no report
        $report = $monitor->inspectRequest(new RequestInput([[InputSource::Query, ['a' => "' or 1=1", 'b' => '<script>alert(1)</script>']]]));
        self::assertSame([Decision::Block, Decision::Block], [$report->decision, $report->previewDecision]);
        $report = $monitor->inspectRequest($query('hello'));
        self::assertSame([Decision::Allow, Decision::Allow], [$report->decision, $report->previewDecision]);
        self::assertCount(5, $reports);

        // results of other detectors have no preview, and without withPreview() there is none
        self::assertNull($monitor->handle(new InspectionResult([], [IncompleteReason::MaxDepth]))->previewDecision);
        $report = SecurityProfile::standard()->buildMonitor()->inspectRequest($query('{{7*7}}'));
        self::assertSame([Decision::Allow, null, null], [$report->decision, $report->previewDecision, $report->toArray()['preview_decision']]);

        // Observe still never blocks
        $observe = SecurityProfile::observe()->withPreview('max')->buildMonitor();
        $report = $observe->inspectRequest($query("abc\u{202E}def"));
        self::assertSame([Decision::Allow, Decision::Block], [$report->decision, $report->previewDecision]);
        $report = $observe->inspectRequest($query('<script>alert(1)</script>'));
        self::assertSame([Decision::Report, Decision::Block], [$report->decision, $report->previewDecision]);

        // only the findings of the enforced level count for the correlation
        $tracker = new AnomalyTracker(new InMemoryStorage(), threshold: 100);
        $correlating = SecurityProfile::standard()->withCorrelation($tracker, 'client-1')->withPreview(SecurityLevel::Max)->buildMonitor();
        $correlating->inspectRequest($query('{{7*7}}'));
        self::assertSame(0, $tracker->getScore('client-1'));
        $correlating->inspectRequest($query('<script>alert(1)</script> {{7*7}}'));
        self::assertSame(4, $tracker->getScore('client-1'));
    }

    public function testPreviewDoesNotChangeTheDecisionOfTheLevel(): void
    {
        $inputs = [
            new RequestInput([[InputSource::Query, ['q' => 'hello']]]),
            new RequestInput([[InputSource::Query, ['q' => '<script>alert(1)</script>']]]),
            new RequestInput([[InputSource::Query, ['q' => '{{7*7}}', 'r' => "abc\u{202E}def"]]]),
            new RequestInput([[InputSource::Body, ['a' => "' or 1=1", 'b' => '../../etc/passwd']]]),
            new RequestInput([[InputSource::Cookie, ['c' => "a\0b"]]]),
            new RequestInput([[InputSource::Query, ['host' => 'example.com; cat /etc/passwd']]]),
            new RequestInput([[InputSource::Header, ['X-Forwarded-Host' => '<script>alert(1)</script>', 'User-Agent' => "\x01"]]]),
            new RequestInput([[InputSource::Body, ['a' => ['b' => 'x']]]], hasUnparsedBody: true),
            new RequestInput([[InputSource::Body, ['password' => "' or 1=1 -- ", 'url' => 'http://169.254.169.254/latest/meta-data/']]]),
        ];

        foreach (SecurityLevel::cases() as $level) {
            foreach (SecurityLevel::cases() as $previewLevel) {
                if ($previewLevel->value <= $level->value) {
                    continue;
                }

                $alone = SecurityProfile::level($level)->buildMonitor();
                $previewAlone = SecurityProfile::level($previewLevel)->buildMonitor();
                $withPreview = SecurityProfile::level($level)->withPreview($previewLevel)->buildMonitor();
                foreach ($inputs as $i => $input) {
                    $report = $withPreview->inspectRequest($input);
                    $message = $level->name . ' with a preview of ' . $previewLevel->name . ', input ' . $i;
                    $expected = $alone->inspectRequest($input);
                    $expectedPreview = $previewAlone->inspectRequest($input);
                    self::assertSame($expected->decision, $report->decision, $message);
                    self::assertSame($expectedPreview->isBlocked(), $report->previewDecision === Decision::Block, $message);
                    // one inspection finds what the two levels find (Observe has rules which Basic does not have)
                    $ruleIds = \array_unique([...$expected->result->ruleIds(), ...$expectedPreview->result->ruleIds()]);
                    self::assertEqualsCanonicalizing($ruleIds, $report->result->ruleIds(), $message);
                }
            }
        }
    }

    public function testPreviewWithARuleWhichThePreviewLevelAlsoHas(): void
    {
        // an added rule is used instead of the rule of the preview level with its ID, and keeps its settings
        $ssti = new RequestInput([[InputSource::Query, ['q' => '{{7*7}}']]]);
        $enforcedRule = SecurityProfile::standard()->withAddedRules([new TemplateInjectionRule()]);
        $report = $enforcedRule->withPreview(SecurityLevel::Strict)->buildMonitor()->inspectRequest($ssti);
        self::assertSame($enforcedRule->buildMonitor()->inspectRequest($ssti)->decision, $report->decision);
        self::assertSame(Decision::Report, $report->decision);
        self::assertSame(Decision::Block, $report->previewDecision);
        self::assertSame(['SSTI-001'], $report->result->ruleIds());

        $xss = new RequestInput([[InputSource::Query, ['q' => '<script>alert(1)</script>']]]);
        $reportOnlyRule = SecurityProfile::basic()->withAddedRules([new XssRule()], reportOnly: true);
        $report = $reportOnlyRule->withPreview(SecurityLevel::Strict)->buildMonitor()->inspectRequest($xss);
        self::assertSame($reportOnlyRule->buildMonitor()->inspectRequest($xss)->decision, $report->decision);
        self::assertSame(Decision::Report, $report->previewDecision);
        self::assertSame(Decision::Block, SecurityProfile::strict()->buildMonitor()->inspectRequest($xss)->decision);
    }

    public function testAFailedRuleWhereOnlyThePreviewInspectsDoesNotChangeTheDecision(): void
    {
        $failingRule = new class implements Rule {
            public function id(): string
            {
                return 'APP-001';
            }

            public function severity(): Severity
            {
                return Severity::Low;
            }

            public function confidence(): Confidence
            {
                return Confidence::Heuristic;
            }

            public function matches(string $value): bool
            {
                return $value === 'trigger' ? throw new \RuntimeException('failed') : false;
            }
        };
        $profile = SecurityProfile::standard()->withAddedRules([$failingRule]);

        // the Standard level does not inspect this header, so the rule only fails for the preview
        $header = new RequestInput([[InputSource::Header, ['X-Custom' => 'trigger']]]);
        self::assertSame(Decision::Allow, $profile->buildMonitor()->inspectRequest($header)->decision);
        $report = $profile->withPreview(SecurityLevel::Strict)->buildMonitor()->inspectRequest($header);
        self::assertSame(Decision::Allow, $report->decision);
        self::assertSame(Decision::Block, $report->previewDecision);
        self::assertSame(['APP-001'], $report->result->failedRuleIds);

        // it does inspect this one
        $userAgent = new RequestInput([[InputSource::Header, ['User-Agent' => 'trigger', 'X-Custom' => '{{7*7}}']]]);
        self::assertSame(Decision::Block, $profile->buildMonitor()->inspectRequest($userAgent)->decision);
        $report = $profile->withPreview(SecurityLevel::Strict)->buildMonitor()->inspectRequest($userAgent);
        self::assertSame(Decision::Block, $report->decision);
        self::assertSame(['SSTI-001'], $report->result->ruleIds());
    }

    public function testPreviewLevelMustBeStricter(): void
    {
        $report = SecurityProfile::basic()->withPreview(2)->buildMonitor()->inspectRequest(new RequestInput([]));
        self::assertSame(Decision::Allow, $report->previewDecision);

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('The preview level must be stricter');
        SecurityProfile::strict()->withPreview(SecurityLevel::Strict);
    }

    public function testPartOfAResultWhichADetectorWouldHaveFound(): void
    {
        $strict = IntrusionDetector::forLevel(SecurityLevel::Strict)->inspectRequest(new RequestInput([
            [InputSource::Query, ['q' => '{{7*7}} <script>alert(1)</script>']],
            [InputSource::Body, ['password' => "' or 1=1 -- ", 'comment' => "' or 1=1 -- "]],
            [InputSource::Header, ['X-Custom' => '../../etc/passwd', 'User-Agent' => '../../etc/passwd']],
        ]));
        $failed = new InspectionResult($strict->findings, [IncompleteReason::MaxValues], ['SSTI-001', 'SQL-001']);
        $standard = IntrusionDetector::forLevel(SecurityLevel::Standard, [Exclusion::field('q', ['XSS-001'])]);

        $part = $standard->partOf($failed);
        self::assertSame(
            ['SQL-001 body.comment', 'PATH-001 header.User-Agent'],
            \array_map(static fn ($finding): string => $finding->ruleId . ' ' . $finding->location->toLogString(), $part->findings),
        );
        self::assertSame([IncompleteReason::MaxValues], $part->incompleteReasons);
        self::assertSame(['SQL-001'], $part->failedRuleIds);
    }

    public function testSafeExtensionWithReportOnlyRules(): void
    {
        $customRule = new class implements Rule {
            public function id(): string
            {
                return 'APP-001';
            }

            public function severity(): Severity
            {
                return Severity::Critical;
            }

            public function confidence(): Confidence
            {
                return Confidence::Heuristic;
            }

            public function matches(string $value): bool
            {
                return \str_contains($value, 'canary-trigger');
            }
        };

        // Shadow rollout: custom rule is inspected and reported even at Standard enforcement, WITHOUT blocking!
        $shadowMonitor = SecurityProfile::standard()
            ->withAddedRules([$customRule], reportOnly: true)
            ->buildMonitor();

        $report = $shadowMonitor->inspectRequest(new RequestInput([[InputSource::Query, ['q' => 'canary-trigger']]]));
        self::assertSame(Decision::Report, $report->decision);
        self::assertSame(['APP-001'], $report->result->ruleIds());
        // a report-only rule which fails does not block either, a rule under test must not take the application down
        self::assertSame(Decision::Report, $shadowMonitor->handle(new InspectionResult([], [], ['APP-001']))->decision);
        self::assertSame(Decision::Block, $shadowMonitor->handle(new InspectionResult([], [], ['APP-001', 'SQL-001']))->decision);

        // Also test report-only doesn't combine with another rule to cross threshold:
        $policy = Policy::enforce(threshold: 8, alwaysBlockRuleIds: ['INPUT-001'], reportOnlyRuleIds: ['APP-001', 'SQL-001']);
        $findings = [
            new \voku\PhpSecurity\Detection\Finding('APP-001', new InputLocation(InputSource::Query, ['a']), Severity::Critical, Confidence::Heuristic),
            new \voku\PhpSecurity\Detection\Finding('SQL-001', new InputLocation(InputSource::Query, ['b']), Severity::High, Confidence::Heuristic),
            new \voku\PhpSecurity\Detection\Finding('XSS-001', new InputLocation(InputSource::Query, ['c']), Severity::High, Confidence::Heuristic),
        ];
        // Only XSS-001 (weight 4) counts toward blocking (< 8) -> Decision::Report
        self::assertSame(Decision::Report, $policy->decide(new InspectionResult($findings)));

        // Policy::enforce(): a failed rule is handled like an incomplete inspection, unless blockFailed is given
        $failed = new InspectionResult([], [], ['XSS-001']);
        self::assertSame(Decision::Block, Policy::enforce()->decide($failed));
        self::assertSame(Decision::Report, Policy::enforce(blockIncomplete: false)->decide($failed));
        self::assertSame(Decision::Block, Policy::enforce(blockIncomplete: false, blockFailed: true)->decide($failed));
        self::assertSame(Decision::Report, Policy::enforce(blockFailed: false)->decide($failed));
        self::assertSame(Decision::Block, Policy::enforce(blockFailed: false)->decide(new InspectionResult([], [IncompleteReason::MaxDepth], ['XSS-001'])));

        // When promoted (reportOnly: false), APP-001 Critical (5) + XSS (4) or higher threshold blocks!
        $enforcedMonitor = SecurityProfile::standard()
            ->withAddedRules([$customRule], reportOnly: false)
            ->withThreshold(5)
            ->buildMonitor();

        $blockedReport = $enforcedMonitor->inspectRequest(new RequestInput([[InputSource::Query, ['q' => 'canary-trigger']]]));
        self::assertSame(Decision::Block, $blockedReport->decision);
    }

    public function testSecurityProfileBuilderMethodsAndCorrelation(): void
    {
        $tracker = new AnomalyTracker(new InMemoryStorage(), threshold: 5);
        $monitor = SecurityProfile::level('standard')
            ->forCms()
            ->withReportOnlyRules('XSS-001')
            ->withLimits(new InspectionLimits(maxDepth: 5))
            ->withBlockIncomplete(false)
            ->withAlwaysBlockRuleIds(['INPUT-001'])
            ->withReporters([])
            ->withCorrelation($tracker, 'test-user');

        self::assertInstanceOf(CorrelatingPolicy::class, $monitor->buildPolicy());
        // CMS body markdown field should allow HTML without XSS-001 or SSTI-001
        $res = $monitor->buildDetector()->inspectRequest(new RequestInput([
            [InputSource::Body, ['markdown' => '<script>alert(1)</script> {{7*7}}']],
        ]));
        self::assertTrue($res->isClean());
    }

    public function testFrameworkExclusionsPresets(): void
    {
        self::assertNotEmpty(FrameworkExclusions::forFramework('wordpress'));
        self::assertNotEmpty(FrameworkExclusions::forFramework('wp'));
        self::assertNotEmpty(FrameworkExclusions::forFramework('laravel'));
        self::assertNotEmpty(FrameworkExclusions::forFramework('cms'));
        self::assertSame([], FrameworkExclusions::forFramework('generic'));

        $this->expectException(\InvalidArgumentException::class);
        FrameworkExclusions::forFramework('nonexistent-framework');
    }

    public function testWordPressAndLaravelPresetsAllowValidAppFieldsWhileBlockingAttacks(): void
    {
        $wpDetector = SecurityProfile::strict()->forWordPress()->buildDetector();
        // WP Gutenberg block comment + HTML + redirect param allowed on dedicated WP fields
        $wpValid = new RequestInput([
            [InputSource::Body, [
                'post_content' => '<!-- wp:paragraph --><p onclick="void(0)">Content</p><!-- /wp:paragraph -->',
                '_wp_http_referer' => '/wp-admin/edit.php?onload=1',
            ]],
        ]);
        self::assertTrue($wpDetector->inspectRequest($wpValid)->isClean());

        // Still catches SQLi in post_content or query!
        $wpAttack = new RequestInput([
            [InputSource::Query, ['p' => '1 UNION SELECT user_pass FROM wp_users']],
        ]);
        self::assertSame(['SQL-001'], $wpDetector->inspectRequest($wpAttack)->ruleIds());

        $laravelDetector = SecurityProfile::strict()->forLaravel()->buildDetector();
        $laravelValid = new RequestInput([
            [InputSource::Body, ['_token' => "abc\u{202E}def", '_previous' => 'https://app.test/?onload=1']],
            [InputSource::Cookie, ['XSRF-TOKEN' => 'style=1;alert(1)', 'laravel_session' => 'abc=1']],
        ]);
        self::assertTrue($laravelDetector->inspectRequest($laravelValid)->isClean());
    }

    public function testSecurityHeadersDefaultsStrictApiAndGuards(): void
    {
        $defaults = SecurityHeaders::defaults();
        self::assertSame('nosniff', $defaults->all()['X-Content-Type-Options']);
        self::assertSame('SAMEORIGIN', $defaults->all()['X-Frame-Options']);

        $strict = SecurityHeaders::strict();
        self::assertArrayHasKey('Strict-Transport-Security', $strict->all());
        self::assertArrayHasKey('Content-Security-Policy', $strict->all());

        $api = SecurityHeaders::api();
        self::assertSame('no-referrer', $api->all()['Referrer-Policy']);

        $custom = SecurityHeaders::custom(['X-Custom' => '1'])
            ->withFrameOptions('DENY')
            ->withHsts(600, false, true)
            ->without('X-Custom');
        self::assertSame([
            'X-Frame-Options' => 'DENY',
            'Strict-Transport-Security' => 'max-age=600; preload',
        ], $custom->all());

        // applyToPsr7 respects existing header unless overwrite: true
        $response = (new Response())->withHeader('X-Frame-Options', 'ALLOW');
        $applied = $defaults->applyToPsr7($response, overwrite: false);
        self::assertSame('ALLOW', $applied->getHeaderLine('X-Frame-Options'));
        self::assertSame('nosniff', $applied->getHeaderLine('X-Content-Type-Options'));

        $overwritten = $defaults->applyToPsr7($response, overwrite: true);
        self::assertSame('SAMEORIGIN', $overwritten->getHeaderLine('X-Frame-Options'));
    }

    public function testSecurityHeadersRejectsNegativeHstsAndCrlfInjection(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        SecurityHeaders::defaults()->withHsts(-1);
    }

    public function testSecurityHeadersRejectsHeaderInjection(): void
    {
        $this->expectException(GuardViolation::class);
        SecurityHeaders::defaults()->withHeader('X-Test', "bad\r\nInjected: 1");
    }

    #[DataProvider('provideInvalidHeaderNames')]
    public function testSecurityHeadersRejectsInvalidHeaderNames(string $name): void
    {
        $this->expectException(GuardViolation::class);
        SecurityHeaders::defaults()->withHeader($name, '1');
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideInvalidHeaderNames(): iterable
    {
        yield 'second header' => ['X-Test: 1' . "\r\n" . 'Injected'];
        yield 'colon' => ['X-Test: a'];
        yield 'space' => ['X-Test '];
        yield 'empty' => [''];
        yield 'non-ASCII' => ['X-Tést'];
    }

    public function testSecurityMiddlewareAppliesSecurityHeaders(): void
    {
        $monitor = SecurityProfile::standard()->buildMonitor();
        $middleware = new SecurityMiddleware(
            $monitor,
            new Psr17Factory(),
            headers: SecurityHeaders::defaults(),
        );

        $handler = new class implements RequestHandlerInterface {
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                return new Response(200);
            }
        };

        $okResponse = $middleware->process((new ServerRequest('GET', 'https://example.com/?insert=1'))->withQueryParams(['insert' => '1']), $handler);
        self::assertSame(200, $okResponse->getStatusCode());
        self::assertSame('nosniff', $okResponse->getHeaderLine('X-Content-Type-Options'));

        $blockedResponse = $middleware->process(new ServerRequest('GET', 'https://example.com/?q=%00'), $handler);
        self::assertSame(403, $blockedResponse->getStatusCode());
        self::assertSame('nosniff', $blockedResponse->getHeaderLine('X-Content-Type-Options'));
    }

    #[BackupGlobals(true)]
    public function testRequestInputJsonFallbackAndIdsFactories(): void
    {
        $_POST = [];
        $_GET = [];
        $_COOKIE = [];
        $_FILES = [];
        $_SERVER['CONTENT_TYPE'] = 'application/json; charset=utf-8';
        $_SERVER['CONTENT_LENGTH'] = '25';
        $_SERVER['REMOTE_ADDR'] = '127.0.0.1';

        $parsed = RequestInput::fromGlobalsWithJsonFallback('{"search":"1 UNION SELECT 1"}');
        self::assertFalse($parsed->hasUnparsedBody);
        self::assertSame(['search' => '1 UNION SELECT 1'], $parsed->parts[2][1]);

        $invalidJson = RequestInput::fromGlobalsWithJsonFallback('{not-json');
        self::assertTrue($invalidJson->hasUnparsedBody);

        // Observe-only logs without blocking
        $logger = new class extends AbstractLogger {
            /** @var list<string> */
            public array $logs = [];

            public function log($level, string|\Stringable $message, array $context = []): void
            {
                $this->logs[] = (string) $message;
            }
        };

        $_GET = ['q' => "1 or 1=1 \0"];
        $observeIds = IntrusionDetectionSystem::observeOnly($logger);
        self::assertTrue($observeIds->protection());
        self::assertCount(1, $logger->logs);

        $wpIds = IntrusionDetectionSystem::forWordPress(SecurityLevel::Standard, $logger);
        self::assertInstanceOf(SecurityHeaders::class, $wpIds->getSecurityHeaders());
        self::assertFalse($wpIds->protection(exitAfterAttack: false));

        $laravelIds = IntrusionDetectionSystem::forLaravel(SecurityLevel::Basic);
        self::assertInstanceOf(SecurityHeaders::class, $laravelIds->getSecurityHeaders());

        $_GET = ['insert' => '1', 'select' => 'all'];
        self::assertTrue($wpIds->protection());
        self::assertTrue($laravelIds->protection());

        $detectorFromLevel = \voku\PhpSecurity\Detection\IntrusionDetector::forLevel(SecurityLevel::Strict);
        self::assertTrue($detectorFromLevel->inspect('safe')->isClean());
        self::assertSame(Decision::Report, SecurityLevel::Observe->toPolicy()->decide(new InspectionResult([], [IncompleteReason::MaxDepth])));
        self::assertSame(Decision::Block, SecurityLevel::Strict->toPolicy()->decide(new InspectionResult([], [IncompleteReason::MaxDepth])));
        self::assertTrue(SecurityProfile::observe()->buildIds()->protection());

        $headers = SecurityHeaders::defaults();
        $idsWithHeaders = SecurityProfile::standard()->buildIds(securityHeaders: $headers);
        self::assertSame($headers, $idsWithHeaders->getSecurityHeaders());
    }
    public function testObserveCorrelationAndReportOnlyRulesNeverBlock(): void
    {
        $finding = new \voku\PhpSecurity\Detection\Finding('APP-001', new InputLocation(InputSource::Query, ['q']), Severity::Critical, Confidence::Heuristic);
        $result = new InspectionResult([$finding]);
        $observe = SecurityProfile::observe()->withCorrelation(new AnomalyTracker(threshold: 1), 'client')->buildMonitor();
        self::assertSame(Decision::Report, $observe->handle($result)->decision);
        self::assertSame(Decision::Report, $observe->handle($result)->decision);

        $shadow = SecurityProfile::standard()->withReportOnlyRules('APP-001')
            ->withCorrelation(new AnomalyTracker(threshold: 1), 'client')->buildMonitor();
        self::assertSame(Decision::Report, $shadow->handle($result)->decision);
        self::assertSame(Decision::Report, $shadow->handle($result)->decision);
    }

    #[BackupGlobals(true)]
    public function testJsonBodyWithoutContentLengthAndInvalidBodyAreInspected(): void
    {
        $_POST = $_GET = $_COOKIE = $_FILES = [];
        $_SERVER['CONTENT_TYPE'] = 'application/json';
        unset($_SERVER['CONTENT_LENGTH']);
        $valid = RequestInput::fromGlobalsWithJsonFallback('{"insert":"1"}');
        self::assertFalse($valid->hasUnparsedBody);
        self::assertSame(['insert' => '1'], $valid->parts[2][1]);
        self::assertTrue(RequestInput::fromGlobalsWithJsonFallback('{invalid')->hasUnparsedBody);
        self::assertTrue(RequestInput::fromGlobalsWithJsonFallback('{"long":"value"}', 5)->hasUnparsedBody);
        self::assertFalse(RequestInput::fromGlobalsWithJsonFallback('')->hasUnparsedBody);
    }

    public function testDuplicateRuleIdsCannotSilentlyDisableDefaultEnforcement(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Rule IDs must be unique.');
        SecurityProfile::standard()->withAddedRules([new \voku\PhpSecurity\Detection\Rule\NullByteRule()], reportOnly: true)->buildMonitor();
    }

}
