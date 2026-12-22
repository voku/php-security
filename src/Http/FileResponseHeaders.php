<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Http;

use voku\PhpSecurity\Guard\GuardViolation;

/**
 * Headers for files from users or other untrusted sources.
 *
 * They replace headers which are already set: with the CSP or the content type of the application, the file could run
 * scripts in its origin.
 */
final class FileResponseHeaders
{
    /**
     * The browser saves the file instead of showing it.
     *
     * @throws GuardViolation if the content type contains control characters
     */
    public static function attachment(string $filename, string $contentType = 'application/octet-stream'): SecurityHeaders
    {
        return SecurityHeaders::custom([
            'Content-Type' => $contentType,
            'Content-Disposition' => self::contentDisposition($filename),
            'X-Content-Type-Options' => 'nosniff',
        ], overwriteByDefault: true);
    }

    /**
     * The browser shows the document without scripts, forms and access to the origin of the application.
     *
     * @throws GuardViolation if the content type contains control characters
     */
    public static function sandboxedInline(string $contentType): SecurityHeaders
    {
        return SecurityHeaders::custom([
            'Content-Type' => $contentType,
            'Content-Disposition' => 'inline',
            'Content-Security-Policy' => "sandbox; default-src 'none'; style-src 'self'; img-src 'self' data:; "
                . "base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
            'X-Content-Type-Options' => 'nosniff',
        ], overwriteByDefault: true);
    }

    /**
     * RFC 6266: an ASCII name for old clients and the UTF-8 name, if there is a difference.
     */
    private static function contentDisposition(string $filename): string
    {
        $isUtf8 = \preg_match('//u', $filename) === 1;
        if ($isUtf8) {
            // control and format characters, e.g. U+202E, which shows "exe.pdf" for "fdp.exe"
            $filename = (string) \preg_replace('/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+/u', '', $filename);
        }

        $parts = \explode('/', \str_replace('\\', '/', $filename));
        // no hidden files, and Windows ignores dots and spaces at the end
        $filename = \trim($parts[\count($parts) - 1], ". \t\r\n\0\x0B");
        if ($filename === '') {
            $filename = 'download';
        }

        // "%" because some clients decode it in the plain parameter
        $ascii = (string) \preg_replace($isUtf8 ? '/[^\x20-\x7E]|["%]/u' : '/[^\x20-\x7E]|["%]/', '_', $filename);
        $value = 'attachment; filename="' . $ascii . '"';
        if ($isUtf8 && $ascii !== $filename) {
            $value .= "; filename*=UTF-8''" . \rawurlencode($filename);
        }

        return $value;
    }
}
