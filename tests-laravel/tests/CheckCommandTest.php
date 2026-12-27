<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Tests\Laravel;

use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Container\Container;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Route;
use voku\PhpSecurity\Laravel\InspectRequest;
use voku\PhpSecurity\Upload\ScanResult;
use voku\PhpSecurity\Upload\VirusScanner;

final class CheckCommandTest extends LaravelTestCase
{
    private function check(int $exitCode): string
    {
        $actual = Artisan::call('php-security:check');
        $output = Artisan::output();
        self::assertSame($exitCode, $actual, $output);

        return $output;
    }

    public function testSaysWhichRoutesAreNotInspected(): void
    {
        Route::get('forgotten', static fn (): string => '');
        self::assertStringContainsString('No request is inspected', $this->check(1));

        Route::post('inspected', static fn (): string => '')->middleware(InspectRequest::class);
        Route::post('left-out', static fn (): string => '')->middleware(InspectRequest::class)->withoutMiddleware(InspectRequest::class);
        $output = $this->check(0);
        self::assertMatchesRegularExpression('/not inspected .* GET\|HEAD forgotten/', $output);
        self::assertMatchesRegularExpression('/not inspected .* POST left-out/', $output);
        self::assertDoesNotMatchRegularExpression('/not inspected .* POST inspected/', $output);
        self::assertStringContainsString('CLAMAV_ADDRESS is not set', $output);
    }

    public function testAScannerHasToFindTheTestFile(): void
    {
        Route::post('inspected', static fn (): string => '')->middleware(InspectRequest::class);

        $this->scanner(static fn (string $path): ScanResult => \md5_file($path) === '44d88612fea8a8f36de82e1278abb02f' ? ScanResult::infected('Eicar') : ScanResult::clean());
        self::assertStringContainsString('found the test file (Eicar)', $this->check(0));

        $this->scanner(static fn (): ScanResult => ScanResult::clean());
        self::assertStringContainsString('did not find the test file', $this->check(1));

        $this->laravel()->forgetInstance(VirusScanner::class);
        $this->configure(['clamav' => ['address' => 'unix:///nowhere/clamd.ctl']]);
        self::assertStringContainsString('SafeUpload accepts no file', $this->check(1));
    }

    public function testAScannerWhichCannotBeCreatedIsAnError(): void
    {
        Route::post('inspected', static fn (): string => '')->middleware(InspectRequest::class);
        // e.g. because something that your own scanner needs is not bound
        $this->laravel()->bind(VirusScanner::class, static fn (Container $app): mixed => $app->make('missing-client'));

        $output = $this->check(1);
        self::assertStringContainsString('The virus scanner cannot be created', $output);
        self::assertStringNotContainsString('CLAMAV_ADDRESS is not set', $output);
    }

    public function testAMistakeInTheConfigurationIsExplained(): void
    {
        $this->configure(['level' => 'hard']);
        self::assertStringContainsString('Unknown security level "hard"', $this->check(1));
    }

    public function testTheConfigurationCanBePublishedAndCached(): void
    {
        $target = $this->laravel()->configPath('php-security.php');
        try {
            Artisan::call('vendor:publish', ['--tag' => 'php-security-config']);
            self::assertFileEquals(__DIR__ . '/../../resources/laravel/config.php', $target);
        } finally {
            File::delete($target);
        }
        $options = $this->laravel()->make(Repository::class)->get('php-security');
        self::assertSame($options, eval('return ' . \var_export($options, true) . ';'));
    }

    /**
     * @param \Closure(string): ScanResult $scan
     */
    private function scanner(\Closure $scan): void
    {
        $this->laravel()->instance(VirusScanner::class, new readonly class ($scan) implements VirusScanner {
            /**
             * @param \Closure(string): ScanResult $scan
             */
            public function __construct(private \Closure $scan)
            {
            }

            public function scanFile(string $path): ScanResult
            {
                return ($this->scan)($path);
            }
        });
    }
}
