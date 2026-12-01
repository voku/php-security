#!/bin/sh
# End-to-end: PHP writes events, a real Fail2ban server has to ban the addresses.
# Needs an installed Fail2ban, but no root: own config copy, own socket, no firewall action.
set -eu

root=$(cd "$(dirname "$0")/../.." && pwd)
config=${FAIL2BAN_CONFIG:-/etc/fail2ban}
work=$(mktemp -d)
cd "$work" # relative socket path, because socket paths are limited to 108 bytes
client="fail2ban-client -c etc -s s.sock -p p.pid"
trap '$client stop >/dev/null 2>&1 || true; rm -rf "$work"' EXIT

mkdir -p etc/filter.d etc/action.d etc/jail.d
cp "$config"/*.conf etc/
cp "$config"/filter.d/*.conf etc/filter.d/
cp "$config"/action.d/*.conf etc/action.d/
printf '[Definition]\nlogtarget = %s/daemon.log\nsocket = s.sock\npidfile = p.pid\ndbfile = None\n' "$work" > etc/fail2ban.local
printf '[Definition]\nactionban =\nactionunban =\n' > etc/action.d/noop.conf
printf '[DEFAULT]\naction = noop\n[sshd]\nenabled = false\n' > etc/jail.local

php "$root/bin/php-security" fail2ban:generate --output-dir=gen --enabled --max-retry=3 --log-path="$work/events.log"
cp gen/filter.d/*.conf etc/filter.d/
cp gen/jail.d/*.local etc/jail.d/
: > events.log

$client -t
TZ=America/New_York fail2ban-server -f -c etc -s s.sock -p p.pid start > server.out 2>&1 &

i=0
until $client ping >/dev/null 2>&1; do
    i=$((i + 1)); [ "$i" -lt 60 ] || { cat server.out; exit 1; }
    sleep 0.5
done

cat > events.php <<'PHP'
<?php

use voku\PhpSecurity\Integration\Fail2ban\Fail2banLogger;
use voku\PhpSecurity\Output\FileLineWriter;
use voku\PhpSecurity\Network\IpAddress;

require $argv[1] . '/vendor/autoload.php';

$logger = new Fail2banLogger(new FileLineWriter($argv[2]));
for ($i = 0; $i < 3; ++$i) {
    $logger->authenticationFailed(IpAddress::tryParse('192.0.2.10'));
    $logger->authenticationFailed(IpAddress::tryParse('2001:db8::10'));
}
$logger->authenticationFailed(IpAddress::tryParse('192.0.2.11'));
PHP
php -d date.timezone=Pacific/Auckland events.php "$root" "$work/events.log"

i=0
until status=$($client status php-security-auth) && echo "$status" | grep -q 'Currently banned:[[:space:]]*2'; do
    i=$((i + 1)); [ "$i" -lt 60 ] || { echo "$status"; cat daemon.log; exit 1; }
    sleep 0.5
done

echo "$status"
banned=$(echo "$status" | grep 'Banned IP list')
echo "$banned" | grep -qF '192.0.2.10'
echo "$banned" | grep -qF '2001:db8::10'
if echo "$banned" | grep -qF '192.0.2.11'; then echo "FAIL: banned below maxretry"; exit 1; fi
echo "OK"
