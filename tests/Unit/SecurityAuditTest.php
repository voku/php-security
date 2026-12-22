<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Tests\Unit;

use PHPUnit\Framework\Attributes\BackupGlobals;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use voku\PhpSecurity\Correlation\AnomalyTracker;
use voku\PhpSecurity\Correlation\FileStorage;
use voku\PhpSecurity\Correlation\InMemoryStorage;
use voku\PhpSecurity\Detection\Finding;
use voku\PhpSecurity\Detection\InputSource;
use voku\PhpSecurity\Detection\IntrusionDetector;
use voku\PhpSecurity\Detection\Rule\CommandInjectionRule;
use voku\PhpSecurity\Detection\Rule\SerializedObjectRule;
use voku\PhpSecurity\Detection\Rule\SqlInjectionRule;
use voku\PhpSecurity\Detection\Rule\SsrfRule;
use voku\PhpSecurity\Detection\Rule\StreamWrapperRule;
use voku\PhpSecurity\Detection\Rule\TemplateInjectionRule;
use voku\PhpSecurity\Network\IpAddress;
use voku\PhpSecurity\Policy\Decision;
use voku\PhpSecurity\Report\ReportContext;
use voku\PhpSecurity\Report\SecurityReport;
use voku\PhpSecurity\Request\RequestInput;
use voku\PhpSecurity\Sanitization\DataMasker;
use voku\PhpSecurity\SecurityProfile;

/**
 * Adversarial regression tests verifying fixes from the internal security audit.
 */
final class SecurityAuditTest extends TestCase
{
    public function testSecurityMonitorAppliesContextAwareCorrelationPerClientIp(): void
    {
        $tracker = new AnomalyTracker(new InMemoryStorage(), slidingWindowSeconds: 60, threshold: 7);
        $monitor = SecurityProfile::standard()
            ->withCorrelation($tracker)
            ->buildMonitor();

        $probe = new RequestInput([[InputSource::Query, ['q' => '<script>alert(1)</script>']]]); // score 4 (< 8)
        $ipA = new ReportContext(IpAddress::tryParse('203.0.113.10'));
        $ipB = new ReportContext(IpAddress::tryParse('203.0.113.11'));

        // First probe from IP A: below single-request threshold (8) and below tracker threshold (7)
        $first = $monitor->inspectRequest($probe, $ipA);
        self::assertSame(Decision::Report, $first->decision);

        // Second probe from IP A: accumulated score = 8 >= 7 -> must block!
        $second = $monitor->inspectRequest($probe, $ipA);
        self::assertSame(Decision::Block, $second->decision);

        // First probe from different IP B must not be blocked by IP A's history
        $otherIp = $monitor->inspectRequest($probe, $ipB);
        self::assertSame(Decision::Report, $otherIp->decision);
    }

    public function testDataMaskerEmptyKeysAndNumericKeySuffixesAndDepthCap(): void
    {
        $emptyMasker = new DataMasker([]);
        self::assertSame(['user' => 'alice'], $emptyMasker->mask(['user' => 'alice']));
        self::assertSame('<User>alice</User>', $emptyMasker->mask('<User>alice</User>'));

        $defaultMasker = new DataMasker(['SECRET']);
        self::assertSame('{"secret2":"XXX"}', $defaultMasker->mask('{"secret2":"topsecret"}'));
        self::assertSame('SECRET2="XXX"', $defaultMasker->mask('SECRET2="topsecret"'));
        self::assertSame('{"password":"XXX"}', DataMasker::maskData('{"password":"sec\"ret"}'));

        // Deep recursion > 64 fails safely to mask value without stack exhaustion
        $deep = 'leaf';
        for ($i = 0; $i < 70; ++$i) {
            $deep = ['k' => $deep];
        }
        $masked = $defaultMasker->mask($deep);
        self::assertIsArray($masked);
        $cursor = $masked;
        for ($i = 0; $i < 64; ++$i) {
            self::assertIsArray($cursor);
            $cursor = $cursor['k'];
        }
        self::assertSame('XXX', $cursor);
    }

    public function testUrlEncodedWrappersAndSerializedObjectsAreDetected(): void
    {
        $wrapper = new StreamWrapperRule();
        self::assertTrue($wrapper->matches('php%3A%2F%2Ffilter%2Fconvert.base64-encode%2Fresource%3Dindex.php'));
        self::assertTrue($wrapper->matches('phar%3a%2f%2f%2ftmp%2ftest.phar'));

        $serialized = new SerializedObjectRule();
        self::assertTrue($serialized->matches('O%3A8%3A%22stdClass%22%3A0%3A%7B%7D'));
    }

    public function testSsrfObfuscatedAndCloudIpv6MetadataEndpoints(): void
    {
        $ssrf = new SsrfRule();

        self::assertTrue($ssrf->matches('http://[fd00:ec2::254]/latest/meta-data/'));
        self::assertTrue($ssrf->matches('http://169.254.170.2/v2/credentials'));
        self::assertTrue($ssrf->matches('http://168.63.129.16/machine/'));
        self::assertTrue($ssrf->matches('http://2852039166/latest/meta-data/'));
        self::assertTrue($ssrf->matches('http://0xa9fea9fe/latest/meta-data/'));
        self::assertTrue($ssrf->matches('http://0251.0376.0251.0376/latest/meta-data/'));
        self::assertTrue($ssrf->matches('http://[::ffff:a9fe:a9fe]/latest/meta-data/'));
    }

    public function testCommandInjectionNewlinesAndIfsBypasses(): void
    {
        $cmd = new CommandInjectionRule();

        self::assertTrue($cmd->matches("127.0.0.1\nwhoami"));
        self::assertTrue($cmd->matches("foo\rcat /etc/passwd"));
        self::assertTrue($cmd->matches(';cat$IFS/etc/passwd'));
        self::assertTrue($cmd->matches('1|whoami'));
    }

    public function testCommandInjectionRuleIsNotDisabledByLineBreakPadding(): void
    {
        // about 10 kB of line breaks made the pattern fail (JIT stack limit), so the rule was skipped for the value
        $result = IntrusionDetector::defaults()->inspect(\str_repeat("\n", 30_000) . '; cat /etc/passwd');

        self::assertSame([], $result->failedRuleIds);
        self::assertTrue($result->hasRule(CommandInjectionRule::ID));
        self::assertFalse((new CommandInjectionRule())->matches(\str_repeat("\r\n \t", 8_000)));
    }

    public function testSqlInjectionRuleIsNotDisabledByDashPadding(): void
    {
        // about 10 kB of dashes behind "' or " made the comment patterns fail (backtrack limit), so the rule was skipped
        $result = IntrusionDetector::defaults()->inspect("select char(114,111,111,116) ' or " . \str_repeat('-', 30_000) . 'x');

        self::assertSame([], $result->failedRuleIds);
        self::assertTrue($result->hasRule(SqlInjectionRule::ID));

        $sql = new SqlInjectionRule();
        self::assertTrue($sql->matches("admin'--" . \str_repeat('-', 30_000)));
        self::assertTrue($sql->matches("' or foo " . \str_repeat('-- ', 10_000)));
        self::assertTrue($sql->matches("' or---"));
        self::assertFalse($sql->matches("' or foo " . \str_repeat('-- ', 10_000) . 'x'));
        self::assertFalse($sql->matches("it's " . \str_repeat('- ', 15_000) . 'done'));
    }

    public function testTemplateInjectionJavaQuotedAndPythonTraversal(): void
    {
        $ssti = new TemplateInjectionRule();

        self::assertTrue($ssti->matches("\${T('java.lang.Runtime')}"));
        self::assertTrue($ssti->matches("{{''.__class__.__mro__}}"));
        self::assertTrue($ssti->matches("{{'7'*7}}"));
        // the search stops at the next "{{", which is found on its own
        self::assertTrue($ssti->matches('{{ a {{ b.__class__ }}'));
        self::assertFalse($ssti->matches('{{ a }} b.__class__'));
        self::assertFalse($ssti->matches(\str_repeat('{', 32_768)));
    }

    #[BackupGlobals(true)]
    public function testChunkedTransferEncodingCannotBypassUnparsedBodyCheck(): void
    {
        $_GET = $_POST = $_COOKIE = $_FILES = [];
        unset($_SERVER['CONTENT_LENGTH']);
        $_SERVER['CONTENT_TYPE'] = 'application/json';
        $_SERVER['HTTP_TRANSFER_ENCODING'] = 'chunked';

        self::assertTrue(RequestInput::fromGlobals()->hasUnparsedBody);
    }

    public function testFileStorageExactExpirationAndSymlinkProtection(): void
    {
        $dir = \sys_get_temp_dir() . '/php-security-audit-' . \bin2hex(\random_bytes(8));
        \mkdir($dir, 0700, true);

        try {
            $time = 1000;
            $storage = new FileStorage($dir, static function () use (&$time): int {
                return $time;
            });

            self::assertSame(4, $storage->record('client-1', 4, 10));
            $time = 1009;
            self::assertSame(4, $storage->getScore('client-1', 10));

            // Exactly at TTL boundary (1010 - 10 = 1000) -> expired!
            $time = 1010;
            self::assertSame(0, $storage->getScore('client-1', 10));

            // Symlink refusal
            $target = $dir . '/victim.txt';
            \file_put_contents($target, 'untouched');
            $symlinkPath = $dir . '/corr_' . \hash('sha256', 'sym-key') . '.json';
            \symlink($target, $symlinkPath);

            self::assertSame(5, $storage->record('sym-key', 5, 60));
            self::assertSame(0, $storage->getScore('sym-key', 60));
            self::assertSame('untouched', \file_get_contents($target));
        } finally {
            $files = \glob($dir . '/*');
            if ($files !== false) {
                foreach ($files as $file) {
                    @\unlink($file);
                }
            }
            @\rmdir($dir);
        }
    }

    public function testWordPressPresetStillInspectsPublicVisitorComments(): void
    {
        $wpDetector = SecurityProfile::strict()->forWordPress()->buildDetector();
        $visitorComment = new RequestInput([
            [InputSource::Body, ['comment' => '<script>alert(1)</script>']],
        ]);

        self::assertSame(['XSS-001'], $wpDetector->inspectRequest($visitorComment)->ruleIds());
    }

    public function testPossessiveRegexVoodooHandlesPathologicalInputsInLinearTime(): void
    {
        $detector = SecurityProfile::max()->buildDetector();
        $longProse = \str_repeat('normal text with numbers 12345 and select union words ', 400);
        $longComments = \str_repeat('/* unclosed comment ', 1000);
        $longBraces = \str_repeat('{{normal_var}} ', 1000);

        $start = \hrtime(true);
        self::assertTrue($detector->inspect($longProse)->isClean());
        self::assertTrue($detector->inspect($longComments)->isClean());
        self::assertTrue($detector->inspect($longBraces)->isClean());
        $elapsedMs = (\hrtime(true) - $start) / 1_000_000;

        self::assertLessThan(200.0, $elapsedMs);
    }

    #[DataProvider('provideBodiesWhichAreSentAsForm')]
    public function testReportsDoNotContainABodyWhichWasSentAsForm(string $body, string $secret): void
    {
        // e.g. "curl -d" without a content type: PHP makes names out of the JSON
        \parse_str($body, $post);
        $result = IntrusionDetector::defaults()->inspectRequest(new RequestInput([[InputSource::Body, $post]]));
        $report = (string) \json_encode(SecurityReport::create($result, Decision::Report));

        self::assertStringContainsString($secret, (string) \json_encode($post));
        self::assertNotSame([], \array_filter($result->findings, static fn (Finding $finding): bool => !$finding->location->isKey));
        self::assertStringContainsString('body.[name]', $report);
        self::assertStringNotContainsString($secret, $report);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideBodiesWhichAreSentAsForm(): iterable
    {
        yield 'JSON' => ['{"password":"hunter2secret","bio":"<a href=javascript:alert(1)>x</a>"}', 'hunter2secret'];
        yield 'number in a JSON list' => ['{"card":[4111111111111111],"bio":"<a href=<script>alert(1)</script>"}', '4111111111111111'];
        yield 'text' => ['password: hunter2secret <a href=<script>alert(1)</script>', 'hunter2secret'];
    }
}
