<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Upload;

/**
 * Scans files with a running ClamAV daemon (clamd).
 *
 * The content is sent through the socket (INSTREAM) instead of the path (SCAN): clamd runs as another user and
 * often cannot read PHP's temporary uploads (mode 0600), and a path could contain a line break.
 *
 * clamd itself reports files above its "MaxFileSize" / "MaxScanSize" and encrypted archives as clean, unless
 * "AlertExceedsMax" and "AlertEncrypted" are enabled in clamd.conf.
 */
final readonly class ClamAvScanner implements VirusScanner
{
    private const int CHUNK_BYTES = 65536;

    private const int MAX_RESPONSE_BYTES = 4096;

    /**
     * @param string $address        e.g. "unix:///var/run/clamav/clamd.ctl" or "tcp://127.0.0.1:3310"; the connection
     *                               is not encrypted, so use TCP only within a trusted network
     * @param float  $timeoutSeconds limit for one complete scan, including the connection
     */
    public function __construct(
        private string $address = 'unix:///var/run/clamav/clamd.ctl',
        private float $timeoutSeconds = 30.0,
    ) {
        if (\preg_match('~^(?:unix|tcp)://.~', $address) !== 1) {
            throw new \InvalidArgumentException('The address must start with "unix://" or "tcp://".');
        }
        if (!\is_finite($timeoutSeconds) || $timeoutSeconds <= 0.0) {
            throw new \InvalidArgumentException('The timeout must be positive.');
        }
    }

    public function isAvailable(): bool
    {
        $deadline = $this->deadline();

        try {
            $socket = $this->connect($deadline);
            try {
                return $this->write($socket, "zPING\0", $deadline) && $this->readResponse($socket, $deadline) === 'PONG';
            } finally {
                \fclose($socket);
            }
        } catch (ScanFailed) {
            return false;
        }
    }

    #[\Override]
    public function scanFile(string $path): ScanResult
    {
        // is_file(): no URLs, pipes or directories
        $file = \is_file($path) ? @\fopen($path, 'rb') : false;
        if ($file === false) {
            throw new ScanFailed('The file is not readable.');
        }

        try {
            $deadline = $this->deadline();
            $socket = $this->connect($deadline);
            try {
                $complete = $this->sendFile($socket, $file, $deadline);
                $result = self::parse($this->readResponse($socket, $deadline));
                if (!$complete && !$result->isInfected()) {
                    throw new ScanFailed('The virus scanner did not read the complete file.');
                }

                return $result;
            } finally {
                \fclose($socket);
            }
        } finally {
            \fclose($file);
        }
    }

    /**
     * @param resource $socket
     * @param resource $file
     *
     * @return bool false if the other side closed the connection before the end of the file
     *
     * @throws ScanFailed
     */
    private function sendFile($socket, $file, float $deadline): bool
    {
        if (!$this->write($socket, "zINSTREAM\0", $deadline)) {
            return false;
        }

        while (!\feof($file)) {
            $chunk = @\fread($file, self::CHUNK_BYTES);
            if ($chunk === false) {
                throw new ScanFailed('The file could not be read completely.');
            }
            if ($chunk !== '' && !$this->write($socket, \pack('N', \strlen($chunk)) . $chunk, $deadline)) {
                // clamd closed the connection, e.g. above "StreamMaxLength": its response has the reason
                return false;
            }
        }

        return $this->write($socket, \pack('N', 0), $deadline);
    }

    /**
     * @throws ScanFailed
     */
    private static function parse(string $response): ScanResult
    {
        if ($response === 'stream: OK') {
            return ScanResult::clean();
        }

        if (\preg_match('/^stream: (.+) FOUND$/sD', $response, $matches) === 1) {
            return ScanResult::infected($matches[1]);
        }

        // also "... ERROR": everything besides an explicit "OK" is not clean
        throw new ScanFailed($response === ''
            ? 'The virus scanner closed the connection without a result.'
            : 'The virus scanner reported no result: ' . \preg_replace('/[^\x20-\x7E]+/', ' ', $response));
    }

    /**
     * @return resource
     *
     * @throws ScanFailed
     */
    private function connect(float $deadline)
    {
        $socket = @\stream_socket_client($this->address, $errorCode, $errorMessage, self::remaining($deadline));
        if ($socket === false) {
            throw new ScanFailed('The virus scanner is not reachable: ' . $errorMessage);
        }

        return $socket;
    }

    /**
     * @param resource $socket
     *
     * @return bool false if the other side closed the connection
     *
     * @throws ScanFailed
     */
    private function write($socket, string $data, float $deadline): bool
    {
        while ($data !== '') {
            self::applyTimeout($socket, $deadline);
            $written = @\fwrite($socket, $data);
            if ($written === false || $written === 0) {
                return false;
            }
            $data = \substr($data, $written);
        }

        return true;
    }

    /**
     * @param resource $socket
     *
     * @throws ScanFailed
     */
    private function readResponse($socket, float $deadline): string
    {
        $response = '';
        while (!\str_contains($response, "\0")) {
            self::applyTimeout($socket, $deadline);
            $part = @\fread($socket, self::MAX_RESPONSE_BYTES);
            if ($part === false || $part === '') {
                if (\stream_get_meta_data($socket)['timed_out']) {
                    throw new ScanFailed('The virus scan took too long.');
                }

                // a response without its end could be cut off
                return '';
            }
            $response .= $part;
            if (\strlen($response) > self::MAX_RESPONSE_BYTES) {
                throw new ScanFailed('The response of the virus scanner is too long.');
            }
        }

        return \explode("\0", $response, 2)[0];
    }

    private function deadline(): float
    {
        return \hrtime(true) / 1e9 + $this->timeoutSeconds;
    }

    /**
     * @throws ScanFailed
     */
    private static function remaining(float $deadline): float
    {
        $remaining = $deadline - \hrtime(true) / 1e9;
        if ($remaining <= 0.0) {
            throw new ScanFailed('The virus scan took too long.');
        }

        return $remaining;
    }

    /**
     * @param resource $socket
     *
     * @throws ScanFailed
     */
    private static function applyTimeout($socket, float $deadline): void
    {
        $remaining = self::remaining($deadline);
        $seconds = (int) $remaining;
        // at least 1 ms: a timeout of zero would fail at once
        \stream_set_timeout($socket, $seconds, \max(1000, (int) (($remaining - $seconds) * 1e6)));
    }
}
