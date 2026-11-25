<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Guard;

final class PathGuard
{
    /**
     * Resolves an *existing* file or directory below $baseDirectory (CWE-22). Symlinks are followed
     * first, so a link which leaves the base directory is rejected as well.
     *
     * The check is only as good as the directory is stable: if untrusted users can create symlinks
     * in there, they can still swap the target afterwards.
     *
     * @throws GuardViolation
     */
    public static function resolveInside(string $baseDirectory, string $relativePath): string
    {
        NullByteGuard::assertNone($relativePath);

        if ($relativePath === '') {
            throw new GuardViolation('The path is empty.');
        }

        $base = \realpath($baseDirectory);
        if ($base === false || !\is_dir($base)) {
            throw new \LogicException('The base directory does not exist.');
        }

        $path = \realpath($base . \DIRECTORY_SEPARATOR . $relativePath);
        if ($path === false) {
            throw new GuardViolation('The path does not exist.');
        }

        // the separator matters: "/data/app-secret" is not inside of "/data/app"
        if ($path !== $base && !\str_starts_with($path, \rtrim($base, \DIRECTORY_SEPARATOR) . \DIRECTORY_SEPARATOR)) {
            throw new GuardViolation('The path is outside of the base directory.');
        }

        return $path;
    }
}
