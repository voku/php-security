<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Cli;

use voku\PhpSecurity\Detection\IntrusionDetector;
use voku\PhpSecurity\Integration\Fail2ban\CheckStatus;
use voku\PhpSecurity\Integration\Fail2ban\ConfigGenerator;
use voku\PhpSecurity\Integration\Fail2ban\Fail2banEvent;
use voku\PhpSecurity\Integration\Fail2ban\JailConfig;
use voku\PhpSecurity\Integration\Fail2ban\ServerCheck;

final readonly class Application
{
    private const string HELP = <<<'TXT'
        Usage:
          php-security ids:benchmark [--iterations=N]                           benchmark inspection engine throughput
          php-security fail2ban:generate --output-dir=DIR [--force] [options]   write config files and INSTALL.md
          php-security fail2ban:generate --print [options]                      print them instead
          php-security fail2ban:check [options]                                 compare this server (read-only)

        Options:
          --iterations=N         number of benchmark iterations (50)
          --name=NAME            jail and filter name (php-security-auth)
          --log-path=PATH        (/var/log/php-security/fail2ban.log)
          --log-owner=USER       user of the PHP process (www-data)
          --events=LIST          auth_failure, rate_limit, abuse (auth_failure)
          --max-retry=N          (5)
          --find-time=SECONDS    (600)
          --ban-time=SECONDS     (3600)
          --ports=LIST           (http,https)
          --ignore-ip=LIST       IPs or CIDR ranges which are never banned, e.g. your proxies
          --enabled              activate the jail with the next Fail2ban reload
          --fail2ban-dir=DIR     fail2ban:check only (/etc/fail2ban)

        This tool never needs root and never changes the system configuration.

        TXT;

    private const array COMMON_OPTIONS = [
        'name', 'log-path', 'log-owner', 'events', 'max-retry', 'find-time', 'ban-time', 'ports', 'ignore-ip', 'enabled',
    ];

    private const array FLAGS = ['enabled', 'force', 'print'];

    /**
     * @param resource $stdout
     * @param resource $stderr
     */
    public function __construct(
        private mixed $stdout,
        private mixed $stderr,
    ) {
    }

    /**
     * @param list<string> $arguments without the script name
     *
     * @return int 0 = ok, 1 = failed, 2 = wrong usage
     */
    public function run(array $arguments): int
    {
        $command = \array_shift($arguments) ?? 'help';

        try {
            return match ($command) {
                'ids:benchmark' => $this->benchmark($this->parse($arguments, ['iterations'])),
                'fail2ban:generate' => $this->generate($this->parse($arguments, ['output-dir', 'force', 'print'])),
                'fail2ban:check' => $this->check($this->parse($arguments, ['fail2ban-dir'])),
                'help', '--help', '-h' => $this->help(),
                default => throw new \InvalidArgumentException("Unknown command, see --help."),
            };
        } catch (\InvalidArgumentException $e) {
            \fwrite($this->stderr, 'Error: ' . $e->getMessage() . "\n");

            return 2;
        } catch (\RuntimeException $e) {
            \fwrite($this->stderr, 'Error: ' . $e->getMessage() . "\n");

            return 1;
        }
    }

    /**
     * @param array<string, string> $options
     */
    private function benchmark(array $options): int
    {
        $iterations = isset($options['iterations']) ? (int) $options['iterations'] : 50;
        if ($iterations < 1) {
            throw new \InvalidArgumentException('--iterations must be a positive integer.');
        }

        $detector = IntrusionDetector::defaults();
        $payloads = [
            '<script>alert(1)</script>',
            '1 UNION SELECT 1,2,3',
            '../../../etc/passwd',
            'Hello world this is a safe string for search',
            'O:8:"stdClass":0:{}',
            '; cat /etc/passwd',
            'http://169.254.169.254/latest/meta-data/',
            '{{7*7}}',
        ];

        $start = \hrtime(true);
        $count = 0;
        for ($i = 0; $i < $iterations; ++$i) {
            foreach ($payloads as $p) {
                $detector->inspect($p);
                ++$count;
            }
        }
        $elapsedSec = (\hrtime(true) - $start) / 1e9;
        $opsPerSec = $elapsedSec > 0 ? (int) ($count / $elapsedSec) : $count;

        \fwrite($this->stdout, \sprintf(
            "Benchmark complete: %d inspections in %.3fs (~%d ops/sec, memory: %.2fMB)\n",
            $count,
            $elapsedSec,
            $opsPerSec,
            \memory_get_peak_usage(true) / (1024 * 1024),
        ));

        return 0;
    }

    private function help(): int
    {
        \fwrite($this->stdout, self::HELP);

        return 0;
    }

    /**
     * @param array<string, string> $options
     */
    private function generate(array $options): int
    {
        $generator = new ConfigGenerator(self::config($options));

        if (isset($options['print'])) {
            foreach ($generator->files() as $path => $content) {
                \fwrite($this->stdout, "### {$path}\n\n{$content}\n");
            }

            return 0;
        }

        $directory = $options['output-dir'] ?? '';
        if ($directory === '') {
            throw new \InvalidArgumentException('Please add --output-dir=DIR or --print.');
        }

        foreach ($generator->writeTo(\rtrim($directory, '/') === '' ? '/' : \rtrim($directory, '/'), isset($options['force'])) as $file) {
            \fwrite($this->stdout, "written: {$file}\n");
        }
        \fwrite($this->stdout, "\nNext step: read INSTALL.md, nothing was installed yet.\n");

        return 0;
    }

    /**
     * @param array<string, string> $options
     */
    private function check(array $options): int
    {
        $exitCode = 0;
        foreach ((new ServerCheck(self::config($options), $options['fail2ban-dir'] ?? '/etc/fail2ban'))->run() as $result) {
            \fwrite($this->stdout, \sprintf("%-8s %-14s %s\n", $result->status->value, $result->name, $result->message));
            if ($result->status === CheckStatus::Fail) {
                $exitCode = 1;
            }
        }

        return $exitCode;
    }

    /**
     * @param list<string> $arguments
     * @param list<string> $additionalOptions
     *
     * @return array<string, string>
     */
    private function parse(array $arguments, array $additionalOptions): array
    {
        $allowed = [...self::COMMON_OPTIONS, ...$additionalOptions];

        $options = [];
        foreach ($arguments as $argument) {
            if (\preg_match('/^--([a-z0-9-]+)(?:=(.*))?$/sD', $argument, $match) !== 1 || !\in_array($match[1], $allowed, true)) {
                throw new \InvalidArgumentException('Unknown option, see --help.');
            }

            $isFlag = \in_array($match[1], self::FLAGS, true);
            if ($isFlag === isset($match[2])) {
                throw new \InvalidArgumentException("--{$match[1]} " . ($isFlag ? 'does not take a value.' : 'needs a value.'));
            }
            $options[$match[1]] = $match[2] ?? '1';
        }

        return $options;
    }

    /**
     * @param array<string, string> $options
     */
    private static function config(array $options): JailConfig
    {
        $defaults = new JailConfig();

        return new JailConfig(
            name: $options['name'] ?? $defaults->name,
            logPath: $options['log-path'] ?? $defaults->logPath,
            events: isset($options['events']) ? self::events($options['events']) : $defaults->events,
            maxRetry: self::integer($options['max-retry'] ?? null, $defaults->maxRetry),
            findTime: self::integer($options['find-time'] ?? null, $defaults->findTime),
            banTime: self::integer($options['ban-time'] ?? null, $defaults->banTime),
            ports: isset($options['ports']) ? \explode(',', $options['ports']) : $defaults->ports,
            ignoreIps: isset($options['ignore-ip']) ? \explode(',', $options['ignore-ip']) : [],
            logOwner: $options['log-owner'] ?? $defaults->logOwner,
            enabled: isset($options['enabled']),
        );
    }

    /**
     * @return non-empty-list<Fail2banEvent>
     */
    private static function events(string $list): array
    {
        return \array_map(
            static fn (string $event): Fail2banEvent => Fail2banEvent::tryFrom($event)
                ?? throw new \InvalidArgumentException('Unknown event, see --help.'),
            \explode(',', $list),
        );
    }

    private static function integer(?string $value, int $default): int
    {
        if ($value === null) {
            return $default;
        }
        if (\preg_match('/^\d{1,9}$/D', $value) !== 1) {
            throw new \InvalidArgumentException('Times and counts must be whole numbers.');
        }

        return (int) $value;
    }
}
