<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Tests\Laravel;

use Illuminate\Contracts\Config\Repository;
use Illuminate\Foundation\Application;
use Illuminate\Support\Arr;
use Orchestra\Testbench\TestCase;
use voku\PhpSecurity\Laravel\Configuration;
use voku\PhpSecurity\Laravel\PhpSecurityServiceProvider;
use voku\PhpSecurity\SecurityProfile;

abstract class LaravelTestCase extends TestCase
{
    /**
     * The ones which a real application discovers in our composer.json.
     *
     * @param Application $app
     *
     * @return list<class-string>
     */
    protected function getPackageProviders($app): array
    {
        $composer = \json_decode((string) \file_get_contents(__DIR__ . '/../../composer.json'), true);
        $providers = Arr::get(\is_array($composer) ? $composer : [], 'extra.laravel.providers');
        self::assertSame([PhpSecurityServiceProvider::class], $providers);

        return $providers;
    }

    /**
     * @param array<string, mixed> $options
     */
    protected function configure(array $options): void
    {
        $config = $this->laravel()->make(Repository::class);
        foreach ($options as $name => $value) {
            $config->set('php-security.' . $name, $value);
        }
        $this->laravel()->forgetInstance(Configuration::class);
        $this->laravel()->forgetInstance(SecurityProfile::class);
    }

    protected function laravel(): Application
    {
        self::assertNotNull($this->app);

        return $this->app;
    }
}
