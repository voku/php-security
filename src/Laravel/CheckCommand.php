<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Laravel;

use Illuminate\Console\Command;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Container\BindingResolutionException;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Foundation\Http\Kernel as HttpKernel;
use Illuminate\Routing\Route;
use Illuminate\Routing\Router;
use voku\PhpSecurity\Upload\ScanFailed;
use voku\PhpSecurity\Upload\VirusScanner;

/**
 * Says what is really protected: installing the package does nothing, and a scanner can be reachable without finding anything.
 */
final class CheckCommand extends Command
{
    /** @var string */
    protected $signature = 'php-security:check';

    /** @var string */
    protected $description = 'Check which routes are inspected and if the virus scanner finds a test file';

    public function handle(Repository $config, Kernel $kernel, Router $router): int
    {
        try {
            $configuration = new Configuration($config->get('php-security'));
        } catch (\InvalidArgumentException $exception) {
            $this->components->error($exception->getMessage());

            return self::FAILURE;
        }

        $level = $config->get('php-security.level');
        $preview = $config->get('php-security.preview');
        $this->components->twoColumnDetail(
            'Level',
            (\is_scalar($level) ? (string) $level : '-') . (\is_scalar($preview) && $preview !== '' ? ', preview of ' . $preview : ''),
        );
        $this->components->twoColumnDetail('Log channel', match ($configuration->logChannel) {
            null => 'default',
            false => 'none',
            default => $configuration->logChannel,
        });

        $isRouted = $this->checkRoutes($kernel, $router);
        $isScanned = $this->checkScanner($configuration);

        return $isRouted && $isScanned ? self::SUCCESS : self::FAILURE;
    }

    private function checkRoutes(Kernel $kernel, Router $router): bool
    {
        $routes = $router->getRoutes()->getRoutes();
        $isGlobal = $kernel instanceof HttpKernel && $kernel->hasMiddleware(InspectRequest::class);
        $missing = $isGlobal ? [] : \array_filter(
            $routes,
            static fn (Route $route): bool => !\in_array(InspectRequest::class, $router->gatherRouteMiddleware($route), true),
        );

        $this->components->twoColumnDetail('Inspected routes', \sprintf('%d of %d', \count($routes) - \count($missing), \count($routes)));
        foreach ($missing as $route) {
            $this->components->twoColumnDetail('  not inspected', \implode('|', \array_filter($route->methods(), \is_string(...))) . ' ' . $route->uri());
        }
        if ($routes !== [] && \count($missing) === \count($routes)) {
            $this->components->error('No request is inspected. Add the middleware ' . InspectRequest::class . ' in bootstrap/app.php.');

            return false;
        }

        return true;
    }

    private function checkScanner(Configuration $configuration): bool
    {
        try {
            $scanner = $this->laravel->make(VirusScanner::class);
        } catch (NoVirusScanner) {
            $this->components->twoColumnDetail('Virus scanner', 'none (CLAMAV_ADDRESS is not set)');

            return true;
        } catch (BindingResolutionException $exception) {
            $this->components->error('The virus scanner cannot be created, so SafeUpload accepts no file: ' . $exception->getMessage());

            return false;
        }

        $file = \tempnam(\sys_get_temp_dir(), 'php-security');
        if ($file === false) {
            $this->components->error('There is no place for a temporary file.');

            return false;
        }
        try {
            // The harmless test file of the industry (eicar.org), which every scanner has to find. It is split, so that no scanner finds it here.
            \file_put_contents($file, 'X5O!P%@AP[4\PZX54(P^)7CC)7}$' . 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE' . '!$H+H*');
            $signature = $scanner->scanFile($file)->signature;
        } catch (ScanFailed $exception) {
            $this->components->error('The virus scanner does not work, so SafeUpload accepts no file: ' . $exception->getMessage());

            return false;
        } finally {
            @\unlink($file);
        }

        if ($signature === null) {
            $this->components->error('The virus scanner did not find the test file of eicar.org. Is its database loaded?');

            return false;
        }
        $this->components->twoColumnDetail('Virus scanner', 'found the test file (' . $signature . ')');

        return true;
    }
}
