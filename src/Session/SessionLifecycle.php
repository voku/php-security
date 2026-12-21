<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Session;

final class SessionLifecycle
{
    /**
     * Call it after every change of the privileges, e.g. login or a switch of the role (CWE-384).
     *
     * @throws \LogicException   if there is no active session
     * @throws \RuntimeException if the old session ID is still in use
     */
    public static function regenerate(): void
    {
        if (\session_status() !== \PHP_SESSION_ACTIVE) {
            throw new \LogicException('There is no active session.');
        }

        if (!@\session_regenerate_id(true)) {
            throw new \RuntimeException('The session ID could not be changed.');
        }
    }

    /**
     * Removes the data and the cookie of the current session, e.g. for the logout (CWE-613).
     *
     * The session has to be active: after session_write_close(), "read_and_close" or without session_start() PHP cannot
     * remove it from its storage, and the user would still be logged in.
     *
     * @throws \LogicException   if there is no active session
     * @throws \RuntimeException if the session still exists in its storage
     */
    public static function destroy(): void
    {
        if (\session_status() !== \PHP_SESSION_ACTIVE) {
            throw new \LogicException('There is no active session.');
        }

        $_SESSION = [];
        $name = \session_name();
        if ($name !== false && !\headers_sent()) {
            $cookie = \session_get_cookie_params();
            unset($cookie['lifetime']);
            // the same attributes as before, otherwise the browser keeps the cookie
            \setcookie($name, '', ['expires' => 1] + $cookie);
        }

        if (!@\session_destroy()) {
            throw new \RuntimeException('The session could not be destroyed.');
        }
    }
}
