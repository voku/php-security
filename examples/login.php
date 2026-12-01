<?php

declare(strict_types=1);

/*
 * Optional integration: failed login => Fail2ban, see docs/fail2ban.md
 */

use voku\PhpSecurity\Integration\Fail2ban\Fail2banLogger;
use voku\PhpSecurity\Network\ClientIpResolver;
use voku\PhpSecurity\Output\FileLineWriter;

require __DIR__ . '/../vendor/autoload.php';

// your real proxies, or an empty list if PHP is directly reachable
$clientIp = (new ClientIpResolver(trustedProxies: ['10.0.0.0/8']))->resolveFromServer();

// without a PSR-3 logger as second argument, write errors throw WriteFailed
$fail2ban = new Fail2banLogger(new FileLineWriter('/var/log/php-security/fail2ban.log'));

$password = $_POST['password'] ?? null;
$hash = '$2y$12$replace-this-with-the-hash-from-your-database';
if (!is_string($password) || !password_verify($password, $hash)) {
    $fail2ban->authenticationFailed($clientIp);
}
