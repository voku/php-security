<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Integration\Fail2ban;

/**
 * Read-only comparison of a server with the expected configuration.
 */
final readonly class ServerCheck
{
    public function __construct(
        private JailConfig $config,
        private string $fail2banDirectory = '/etc/fail2ban',
    ) {
    }

    /**
     * @return list<CheckResult>
     */
    public function run(): array
    {
        $files = (new ConfigGenerator($this->config))->files();
        $name = $this->config->name;

        return [
            $this->logFile(),
            $this->logDirectory(),
            $this->deployed('Filter', "filter.d/{$name}.conf", $files["filter.d/{$name}.conf"], CheckStatus::Fail),
            // thresholds may be tuned on the server
            $this->deployed('Jail', "jail.d/{$name}.local", $files["jail.d/{$name}.local"], CheckStatus::Warn),
            $this->jailEnabled($name),
        ];
    }

    private function logFile(): CheckResult
    {
        $path = $this->config->logPath;

        return match (true) {
            \is_link($path) => new CheckResult(CheckStatus::Fail, 'Log file', "{$path} is a symlink"),
            !\is_file($path) => new CheckResult(CheckStatus::Fail, 'Log file', "{$path} does not exist (or is not visible for this user)"),
            \is_writable($path) => new CheckResult(CheckStatus::Pass, 'Log file', "{$path} is writable for the current user"),
            default => new CheckResult(
                CheckStatus::Unknown,
                'Log file',
                "{$path} is not writable for the current user, run this check as \"{$this->config->logOwner}\"",
            ),
        };
    }

    private function logDirectory(): CheckResult
    {
        $directory = \dirname($this->config->logPath);
        $permissions = @\fileperms($directory);

        if ($permissions === false) {
            return new CheckResult(CheckStatus::Fail, 'Log directory', "{$directory} does not exist (or is not visible for this user)");
        }
        if (($permissions & 0o002) !== 0) {
            return new CheckResult(CheckStatus::Fail, 'Log directory', "{$directory} is world-writable, every local user could replace the log");
        }

        return new CheckResult(CheckStatus::Pass, 'Log directory', "{$directory} is not world-writable");
    }

    private function deployed(string $label, string $relativePath, string $expected, CheckStatus $ifDifferent): CheckResult
    {
        $path = $this->fail2banDirectory . '/' . $relativePath;

        if (!\is_file($path)) {
            return new CheckResult(CheckStatus::Fail, $label, "{$path} is not installed (or is not visible for this user)");
        }

        $content = @\file_get_contents($path);
        if ($content === false) {
            return new CheckResult(CheckStatus::Unknown, $label, "{$path} is not readable for the current user");
        }

        return $content === $expected
            ? new CheckResult(CheckStatus::Pass, $label, "{$path} is up to date")
            : new CheckResult($ifDifferent, $label, "{$path} differs from the generated file");
    }

    private function jailEnabled(string $name): CheckResult
    {
        $path = "{$this->fail2banDirectory}/jail.d/{$name}.local";
        $content = \is_file($path) ? @\file_get_contents($path) : false;

        if ($content === false) {
            return new CheckResult(CheckStatus::Unknown, 'Jail status', 'no readable jail file');
        }
        if (\preg_match('/^enabled\s*=\s*(?:true|yes|on|1)\s*$/mi', $content) !== 1) {
            return new CheckResult(CheckStatus::Fail, 'Jail status', "the jail is not enabled in {$path}");
        }

        // the file can be overruled elsewhere and the service may be stopped, only the daemon knows
        return new CheckResult(
            CheckStatus::Unknown,
            'Jail status',
            "enabled in {$path}, please verify with: sudo fail2ban-client status {$name}",
        );
    }
}
