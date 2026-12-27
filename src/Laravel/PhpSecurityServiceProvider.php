<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Laravel;

use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Container\BindingResolutionException;
use Illuminate\Contracts\Container\Container;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Log\LogManager;
use Illuminate\Support\ServiceProvider;
use voku\PhpSecurity\Report\CallbackReporter;
use voku\PhpSecurity\Report\PsrLogReporter;
use voku\PhpSecurity\Report\SecurityReport;
use voku\PhpSecurity\SecurityMonitor;
use voku\PhpSecurity\SecurityProfile;
use voku\PhpSecurity\Upload\VirusScanner;

/**
 * Laravel finds this provider itself. It inspects nothing until you add the middleware InspectRequest.
 *
 * To add your own rules: `$this->app->extend(SecurityProfile::class, fn (SecurityProfile $profile) => $profile->withAddedRules([...]))`.
 */
final class PhpSecurityServiceProvider extends ServiceProvider
{
    private const string RESOURCES = __DIR__ . '/../../resources/laravel';

    #[\Override]
    public function register(): void
    {
        $this->mergeConfigFrom(self::RESOURCES . '/config.php', 'php-security');

        $this->app->singleton(
            Configuration::class,
            static fn (Container $app): Configuration => new Configuration($app->make(Repository::class)->get('php-security')),
        );
        $this->app->singleton(SecurityProfile::class, static function (Container $app): SecurityProfile {
            $configuration = $app->make(Configuration::class);
            $events = $app->make(Dispatcher::class);
            $reporters = [new CallbackReporter(static function (SecurityReport $report) use ($events): void {
                $events->dispatch($report);
            })];
            if ($configuration->logChannel !== false) {
                \array_unshift($reporters, new PsrLogReporter($app->make(LogManager::class)->channel($configuration->logChannel)));
            }

            return $configuration->profile($reporters);
        });
        // for input which is not part of a request, e.g. of a queued job
        $this->app->bind(SecurityMonitor::class, static fn (Container $app): SecurityMonitor => $app->make(SecurityProfile::class)->buildMonitor());
        $this->app->bind(VirusScanner::class, static fn (Container $app): VirusScanner => $app->make(Configuration::class)->scanner
            ?? throw new BindingResolutionException('There is no virus scanner: set CLAMAV_ADDRESS, bind your own VirusScanner, or decide against a scan with withoutVirusScan().'));
    }

    public function boot(): void
    {
        $this->loadTranslationsFrom(self::RESOURCES . '/lang', 'php-security');

        if ($this->app->runningInConsole()) {
            $this->publishes([self::RESOURCES . '/config.php' => $this->app->configPath('php-security.php')], 'php-security-config');
            $this->publishes([self::RESOURCES . '/lang' => $this->app->langPath('vendor/php-security')], 'php-security-lang');
            $this->commands([CheckCommand::class]);
        }
    }
}
