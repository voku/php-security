<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Session;

/**
 * One token per session (synchronizer token pattern, CWE-352).
 */
final readonly class SessionCsrfToken
{
    private const int RANDOM_BYTES = 32;

    /**
     * @param non-empty-string $sessionKey
     */
    public function __construct(
        private string $sessionKey = 'csrf_token',
    ) {
    }

    /**
     * The token for forms and request headers; created at the first call.
     *
     * @throws \LogicException if there is no active session
     */
    public function get(): string
    {
        return $this->stored() ?? $this->rotate();
    }

    /**
     * Call it together with SessionLifecycle::regenerate(), so that a token from before the login is not valid anymore.
     *
     * @throws \LogicException if there is no active session
     */
    public function rotate(): string
    {
        self::assertActiveSession();

        $token = \bin2hex(\random_bytes(self::RANDOM_BYTES));
        $_SESSION[$this->sessionKey] = $token;

        return $token;
    }

    /**
     * @param mixed $submitted raw request value; everything besides the exact string is invalid
     *
     * @throws \LogicException if there is no active session
     */
    public function isValid(#[\SensitiveParameter] mixed $submitted): bool
    {
        $stored = $this->stored();

        return $stored !== null && \is_string($submitted) && \hash_equals($stored, $submitted);
    }

    private function stored(): ?string
    {
        self::assertActiveSession();

        $token = $_SESSION[$this->sessionKey] ?? null;

        return \is_string($token) && $token !== '' ? $token : null;
    }

    private static function assertActiveSession(): void
    {
        if (\session_status() !== \PHP_SESSION_ACTIVE) {
            throw new \LogicException('There is no active session.');
        }
    }
}
