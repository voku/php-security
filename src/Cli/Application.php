<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Cli;

use voku\PhpSecurity\Detection\Confidence;
use voku\PhpSecurity\Detection\Finding;
use voku\PhpSecurity\Detection\IncompleteReason;
use voku\PhpSecurity\Detection\InputLocation;
use voku\PhpSecurity\Detection\InputSource;
use voku\PhpSecurity\Detection\InspectionResult;
use voku\PhpSecurity\Detection\IntrusionDetector;
use voku\PhpSecurity\Detection\Severity;
use voku\PhpSecurity\Integration\Fail2ban\CheckStatus;
use voku\PhpSecurity\Integration\Fail2ban\ConfigGenerator;
use voku\PhpSecurity\Integration\Fail2ban\Fail2banEvent;
use voku\PhpSecurity\Integration\Fail2ban\JailConfig;
use voku\PhpSecurity\Integration\Fail2ban\ServerCheck;
use voku\PhpSecurity\Policy\Decision;
use voku\PhpSecurity\Policy\Policy;
use voku\PhpSecurity\Report\SecurityReport;
use voku\PhpSecurity\SecurityLevel;

final readonly class Application
{
    private const string HELP = <<<'TXT'
        Usage:
          php-security ids:benchmark [--iterations=N]                           benchmark inspection engine throughput
          php-security level:advise --reports=FILE [--level=LEVEL]              what each level would block of recorded reports
          php-security fail2ban:generate --output-dir=DIR [--force] [options]   write config files and INSTALL.md
          php-security fail2ban:generate --print [options]                      print them instead
          php-security fail2ban:check [options]                                 compare this server (read-only)

        Options:
          --iterations=N         number of benchmark iterations (50)
          --reports=FILE         level:advise only, the JSON Lines file of a JsonLinesReporter
          --level=LEVEL          level:advise only, lists what this level would block in addition: basic, standard, strict, max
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

    private const int MAX_REPORT_LINE_BYTES = 1_048_576;

    private const int MAX_LISTED_CONTENTS = 20;

    private const int MAX_COUNTED_CONTENTS = 10_000;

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
                'level:advise' => $this->advise($this->parse($arguments, ['reports', 'level'])),
                'fail2ban:generate' => $this->generate($this->parse($arguments, [...self::COMMON_OPTIONS, 'output-dir', 'force', 'print'])),
                'fail2ban:check' => $this->check($this->parse($arguments, [...self::COMMON_OPTIONS, 'fail2ban-dir'])),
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

    /**
     * @param array<string, string> $options
     */
    private function advise(array $options): int
    {
        $path = $options['reports'] ?? throw new \InvalidArgumentException('Please add --reports=FILE.');
        $detail = isset($options['level']) ? SecurityLevel::fromInput($options['level']) : null;

        // the result is checked
        $handle = \is_file($path) ? @\fopen($path, 'rb') : false;
        if ($handle === false) {
            throw new \RuntimeException('The reports file could not be read.');
        }

        $levels = SecurityLevel::cases();
        $detectors = \array_map(static fn (SecurityLevel $level): IntrusionDetector => IntrusionDetector::forLevel($level), $levels);
        $policies = \array_map(static fn (SecurityLevel $level): Policy => $level->toPolicy(), $levels);
        $blocked = \array_fill(0, \count($levels), 0);
        $reports = $skipped = $truncated = $withFailedRule = $blockedBefore = $blockedByPreview = $added = 0;
        $contents = [];

        try {
            while (($line = \fgets($handle, self::MAX_REPORT_LINE_BYTES)) !== false) {
                if (\strlen($line) === self::MAX_REPORT_LINE_BYTES - 1 && !\str_ends_with($line, "\n")) {
                    // a longer line is not a report: the rest of it is skipped too, it could look like one
                    do {
                        $rest = \fgets($handle, self::MAX_REPORT_LINE_BYTES);
                    } while ($rest !== false && !\str_ends_with($rest, "\n"));
                    ++$skipped;

                    continue;
                }
                if (\trim($line) === '') {
                    continue;
                }

                $report = \json_decode($line, true, 8);
                $isReport = \is_array($report)
                    && ($report['schema_version'] ?? null) === SecurityReport::SCHEMA_VERSION
                    && ($report['event'] ?? null) === 'security.inspection'
                    && \is_array($report['findings'] ?? null)
                    && \is_array($report['incomplete_reasons'] ?? null)
                    && \is_array($report['failed_rule_ids'] ?? null);

                $findings = $reasons = $failedRuleIds = [];
                foreach ($isReport ? $report['findings'] : [] as $row) {
                    $ruleId = \is_array($row) ? ($row['rule_id'] ?? null) : null;
                    $segments = \is_array($row) && \is_string($row['location'] ?? null) ? \explode('.', $row['location']) : [''];
                    $source = InputSource::tryFrom($segments[0]);
                    $severity = \is_array($row) && \is_string($row['severity'] ?? null) ? Severity::tryFrom($row['severity']) : null;
                    if (!\is_string($ruleId) || $ruleId === '' || $source === null || $severity === null) {
                        $isReport = false;

                        break;
                    }

                    // the confidence does not change a decision
                    $location = new InputLocation($source, \array_slice($segments, 1), \end($segments) === '[key]');
                    $findings[] = new Finding($ruleId, $location, $severity, Confidence::Heuristic);
                }
                foreach ($isReport ? $report['incomplete_reasons'] : [] as $value) {
                    $reason = \is_string($value) ? IncompleteReason::tryFrom($value) : null;
                    if ($reason === null) {
                        $isReport = false;

                        break;
                    }
                    $reasons[] = $reason;
                }
                foreach ($isReport ? $report['failed_rule_ids'] : [] as $value) {
                    if (!\is_string($value) || $value === '') {
                        $isReport = false;

                        break;
                    }
                    $failedRuleIds[] = $value;
                }

                if (!$isReport) {
                    ++$skipped;

                    continue;
                }

                $result = new InspectionResult($findings, $reasons, $failedRuleIds);
                $wasBlocked = ($report['decision'] ?? null) === Decision::Block->value;
                ++$reports;
                $blockedBefore += (int) $wasBlocked;
                $blockedByPreview += (int) (($report['preview_decision'] ?? null) === Decision::Block->value);
                $truncated += (int) (\is_int($report['findings_total'] ?? null) && $report['findings_total'] > \count($findings));
                $withFailedRule += (int) ($failedRuleIds !== []);

                foreach ($levels as $level) {
                    $part = $detectors[$level->value]->partOf($result);
                    if ($policies[$level->value]->decide($part) !== Decision::Block) {
                        continue;
                    }
                    ++$blocked[$level->value];
                    if ($level !== $detail || $wasBlocked) {
                        continue;
                    }

                    ++$added;
                    $keys = [];
                    foreach ($part->findings as $finding) {
                        $keys[] = \sprintf('%-12s %s', $finding->ruleId, \implode('.', [$finding->location->source->value, ...$finding->location->path]));
                    }
                    foreach ($level->blockIncomplete() ? $part->incompleteReasons : [] as $reason) {
                        $keys[] = 'incomplete:  ' . $reason->value;
                    }
                    foreach ($level->blockFailed() ? $part->failedRuleIds : [] as $ruleId) {
                        $keys[] = 'failed rule: ' . $ruleId;
                    }
                    foreach (\array_unique($keys) as $key) {
                        // the file is not trusted: printable, bounded, and a bounded number of them
                        $key = \substr((string) \preg_replace('/[^A-Za-z0-9_.?\[\]: -]/', '?', $key), 0, 400);
                        if (isset($contents[$key]) || \count($contents) < self::MAX_COUNTED_CONTENTS) {
                            $contents[$key] = ($contents[$key] ?? 0) + 1;
                        }
                    }
                }
            }
        } finally {
            \fclose($handle);
        }

        \fwrite($this->stdout, \sprintf(
            "Reports read: %d (blocked when recorded: %d, blocked by their preview: %d)\nLines skipped: %d\n\nReports which a level would block:\n",
            $reports,
            $blockedBefore,
            $blockedByPreview,
            $skipped,
        ));
        foreach ($levels as $level) {
            \fwrite($this->stdout, \sprintf("  %-9s %d\n", \strtolower($level->name), $blocked[$level->value]));
        }

        if ($detail !== null) {
            \fwrite($this->stdout, \sprintf(
                "\nThe level \"%s\" would block %d reports which were not blocked when recorded. They contain:\n",
                \strtolower($detail->name),
                $added,
            ));
            \arsort($contents);
            foreach (\array_slice($contents, 0, self::MAX_LISTED_CONTENTS, true) as $key => $count) {
                \fwrite($this->stdout, \sprintf("  %6d  %s\n", $count, $key));
            }
            if (\count($contents) > self::MAX_LISTED_CONTENTS) {
                \fwrite($this->stdout, \sprintf("  ... and %d more\n", \count($contents) - self::MAX_LISTED_CONTENTS));
            }
        }

        if ($truncated > 0) {
            \fwrite($this->stdout, "\n{$truncated} reports have more findings than a report lists: a level can block more of these than counted here.\n");
        }
        if ($withFailedRule > 0) {
            \fwrite($this->stdout, "\n{$withFailedRule} reports have a failed rule, and a report does not say in which field: a level which has the rule is counted\nas if it had failed there too, also if the level does not inspect that field (e.g. a header below strict).\n");
        }
        \fwrite($this->stdout, <<<'TXT'

            Only reported requests are in the file, and a level is only judged correctly from reports of a setup which
            inspects at least as much: the level itself, a stricter one, or SecurityProfile::withPreview() of it.
            Extra rules, exclusions and overrides of your profile are not known here.

            TXT);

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
     * @param list<string> $allowed
     *
     * @return array<string, string>
     */
    private function parse(array $arguments, array $allowed): array
    {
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
