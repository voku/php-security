# Fail2ban (optional)

One possible integration, nothing else in this package depends on it. For logs, SIEM, events, ... see
[reporting](reporting.md).

It is made for events your application is sure about (failed logins, exceeded rate limits, confirmed abuse). There is
intentionally no event for IDS findings: a false positive must not lock somebody out of the whole server.

## Application

```php
$fail2ban = new Fail2banLogger(new FileLineWriter('/var/log/php-security/fail2ban.log'), $psrLogger);

$fail2ban->authenticationFailed($clientIp);                           // result of ClientIpResolver
$fail2ban->report(Fail2banEvent::RateLimitExceeded, $clientIp);
```

Complete example: [examples/login.php](../examples/login.php)

An unknown client (`null`) is never logged. A fallback to the address of a proxy would ban all users at once.

The log needs its own file and its own writer. A formatter which adds something to the line (like the default one of
Monolog) breaks the filter, and then nobody is banned anymore without any error.

## Server

```sh
vendor/bin/php-security fail2ban:generate --output-dir=build/fail2ban --max-retry=5 --ignore-ip=10.0.0.0/8
```

writes everything for your settings, but does not install anything:

| File                         | Purpose                                                           |
|------------------------------|-------------------------------------------------------------------|
| `INSTALL.md`                 | the commands for your server, and what to check in your network   |
| `filter.d/`, `jail.d/`       | Fail2ban configuration, the jail is disabled without `--enabled`  |
| `logrotate.d/`               | rotation of the log                                               |
| `fixtures/`                  | lines to test the filter with `fail2ban-regex`                    |

Compare a server with the same settings (read-only):

```sh
vendor/bin/php-security fail2ban:check --max-retry=5 --ignore-ip=10.0.0.0/8
```

`UNKNOWN` means that it could not be checked, it is never reported as `PASS`. All options: `vendor/bin/php-security --help`

## Events

| Event          | Enum                                   | In the default jail |
|----------------|----------------------------------------|---------------------|
| `auth_failure` | `Fail2banEvent::AuthenticationFailure` | yes                 |
| `rate_limit`   | `Fail2banEvent::RateLimitExceeded`     | `--events=...`      |
| `abuse`        | `Fail2banEvent::AbuseConfirmed`        | `--events=...`      |

## How it is tested

- `composer test:fail2ban`: the real `fail2ban-regex` with the generated filter and lines of the real logger
- `tests/Integration/fail2ban-server.sh`: a real Fail2ban server with different time zones, which has to ban IPv4 and IPv6
  addresses after `maxretry` events and nobody else. It runs without root and without firewall actions.
