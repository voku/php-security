<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Tests\Unit;

use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\TestCase;
use voku\PhpSecurity\Session\SessionCsrfToken;
use voku\PhpSecurity\Session\SessionLifecycle;

#[RunTestsInSeparateProcesses]
final class SessionTest extends TestCase
{
    private string $directory = '';

    protected function setUp(): void
    {
        $this->directory = \sys_get_temp_dir() . '/php-security-' . \bin2hex(\random_bytes(8));
        \mkdir($this->directory, 0700);
        \session_save_path($this->directory);
        \session_start();
    }

    protected function tearDown(): void
    {
        if (\session_status() === \PHP_SESSION_ACTIVE) {
            \session_destroy();
        }
        foreach ((array) \glob($this->directory . '/*') as $file) {
            \unlink((string) $file);
        }
        \rmdir($this->directory);
    }

    public function testCsrfToken(): void
    {
        $csrf = new SessionCsrfToken();
        self::assertFalse($csrf->isValid(''), 'no token yet');
        self::assertFalse($csrf->isValid(null), 'no token yet');

        $token = $csrf->get();
        self::assertMatchesRegularExpression('/^[0-9a-f]{64}$/D', $token);
        self::assertSame($token, $csrf->get());
        self::assertTrue($csrf->isValid($token));

        foreach ([null, '', 0, true, [$token], $token . 'x', \strtoupper($token) . ' '] as $submitted) {
            self::assertFalse($csrf->isValid($submitted));
        }

        self::assertFalse((new SessionCsrfToken('other'))->isValid($token));

        $newToken = $csrf->rotate();
        self::assertFalse($csrf->isValid($token));
        self::assertTrue($csrf->isValid($newToken));
    }

    public function testCsrfTokenIgnoresABrokenSessionValue(): void
    {
        $_SESSION['csrf_token'] = '';
        self::assertFalse((new SessionCsrfToken())->isValid(''));
        self::assertNotSame('', (new SessionCsrfToken())->get());
    }

    public function testCsrfTokenNeedsASession(): void
    {
        \session_write_close();

        $this->expectException(\LogicException::class);
        (new SessionCsrfToken())->get();
    }

    public function testRegenerateKeepsTheDataAndRemovesTheOldSession(): void
    {
        $_SESSION['user'] = 1;
        $oldId = (string) \session_id();

        SessionLifecycle::regenerate();

        self::assertNotSame($oldId, \session_id());
        self::assertSame(['user' => 1], $_SESSION);
        self::assertFileDoesNotExist($this->directory . '/sess_' . $oldId);
    }

    public function testRegenerateNeedsASession(): void
    {
        \session_write_close();

        $this->expectException(\LogicException::class);
        SessionLifecycle::regenerate();
    }

    public function testDestroy(): void
    {
        $_SESSION['user'] = 1;
        $id = (string) \session_id();

        SessionLifecycle::destroy();

        self::assertSame([], $_SESSION);
        self::assertNotSame(\PHP_SESSION_ACTIVE, \session_status());
        self::assertFileDoesNotExist($this->directory . '/sess_' . $id);
    }

    public function testDestroyNeedsASession(): void
    {
        $_SESSION['user'] = 1;
        \session_write_close();

        // the session is still in its storage: the logout must not look successful
        $this->expectException(\LogicException::class);
        SessionLifecycle::destroy();
    }
}
