<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Tests\Unit;

use PHPUnit\Framework\Attributes\BackupGlobals;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use voku\PhpSecurity\Detection\Exclusion;
use voku\PhpSecurity\Detection\InputSource;
use voku\PhpSecurity\IntrusionDetectionSystem;
use voku\PhpSecurity\Network\ClientIpResolver;
use voku\PhpSecurity\Report\SecurityReport;
use voku\PhpSecurity\Request\RequestInput;
use voku\PhpSecurity\SecurityMonitor;

final class IntrusionDetectionSystemTest extends TestCase
{
    #[BackupGlobals(true)]
    public function testCleanRequestReturnsTrue(): void
    {
        $_GET = ['q' => 'normal-search'];
        $_POST = [];
        $_COOKIE = [];
        $_SERVER['REMOTE_ADDR'] = '127.0.0.1';

        $ids = new IntrusionDetectionSystem();

        self::assertTrue($ids->protection());
    }

    #[BackupGlobals(true)]
    public function testAttackDetectedWithoutExit(): void
    {
        $_GET = ['q' => "1 or 1=1 \0"];
        $_POST = [];
        $_COOKIE = [];
        $_SERVER['REMOTE_ADDR'] = '127.0.0.1';

        $exitCalled = false;
        $ids = new IntrusionDetectionSystem(
            exitHandler: static function () use (&$exitCalled): void {
                $exitCalled = true;
            },
        );

        $result = $ids->protection(exitAfterAttack: false);

        self::assertFalse($result);
        self::assertFalse($exitCalled);
    }

    #[BackupGlobals(true)]
    public function testAttackDetectedWithCustomOnAttackCallback(): void
    {
        $_GET = ['q' => "1 or 1=1 \0"];
        $_POST = [];
        $_COOKIE = [];
        $_SERVER['REMOTE_ADDR'] = '127.0.0.1';

        $attackReport = null;
        $exitFlag = null;

        $ids = new IntrusionDetectionSystem(
            onAttack: static function (SecurityReport $report, bool $exitAfterAttack) use (&$attackReport, &$exitFlag): void {
                $attackReport = $report;
                $exitFlag = $exitAfterAttack;
            },
        );

        $result = $ids->protection(exitAfterAttack: true);

        self::assertFalse($result);
        self::assertNotNull($attackReport);
        self::assertTrue($attackReport->isBlocked());
        self::assertTrue($exitFlag);
    }

    #[BackupGlobals(true)]
    public function testDefaultOnAttackOutputsWarningAndCallsExitHandler(): void
    {
        $_GET = ['q' => "1 or 1=1 \0"];
        $_POST = [];
        $_COOKIE = [];
        $_SERVER['REMOTE_ADDR'] = '127.0.0.1';

        $exitCalled = false;
        $ids = new IntrusionDetectionSystem(
            exitHandler: static function () use (&$exitCalled): void {
                $exitCalled = true;
            },
        );

        \ob_start();
        $result = $ids->protection(exitAfterAttack: true);
        $output = (string) \ob_get_clean();

        self::assertFalse($result);
        self::assertTrue($exitCalled);
        self::assertStringContainsString('Security violation detected', $output);
    }

    #[BackupGlobals(true)]
    #[RunInSeparateProcess]
    public function testDefaultOnAttackSets403AndNoStoreWhenHeadersNotSent(): void
    {
        $_GET = ['q' => "1 or 1=1 \0"];
        $_POST = [];
        $_COOKIE = [];
        $_SERVER['REMOTE_ADDR'] = '127.0.0.1';

        $exitCalled = false;
        $sentHeaders = [];
        $ids = new IntrusionDetectionSystem(
            exitHandler: static function () use (&$exitCalled): void {
                $exitCalled = true;
            },
            headerSender: static function (string $header) use (&$sentHeaders): void {
                $sentHeaders[] = $header;
            },
        );

        \ob_start();
        $result = $ids->protection(exitAfterAttack: true);
        $output = (string) \ob_get_clean();

        self::assertFalse($result);
        self::assertTrue($exitCalled);
        self::assertSame(403, \http_response_code());
        self::assertSame(['Cache-Control: no-store'], $sentHeaders);
        self::assertStringContainsString('Security violation detected', $output);
    }

    #[BackupGlobals(true)]
    public function testDefaultsFactoryWithExclusionAndLogger(): void
    {
        $_GET = ['translation' => '<script>alert(1)</script>'];
        $_POST = [];
        $_COOKIE = [];
        $_SERVER['REMOTE_ADDR'] = '127.0.0.1';

        $ids = IntrusionDetectionSystem::defaults(
            exclusions: [Exclusion::field('translation', ['XSS-001'], InputSource::Query)],
            logger: new NullLogger(),
        );

        self::assertTrue($ids->protection());
        self::assertCount(0, $ids->getMonitor()->inspectRequest(RequestInput::fromGlobals())->result->findings);
        self::assertNull($ids->getIpResolver()->resolveFromServer([]));
    }

}
