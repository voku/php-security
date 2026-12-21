<?php

declare(strict_types=1);

/*
 * Speaks the INSTREAM protocol of clamd for one connection: php fake-clamd.php SOCKET MODE
 */

// not $argv: it is undefined without "register_argc_argv"
$arguments = $_SERVER['argv'] ?? null;
$socketPath = \is_array($arguments) ? $arguments[1] ?? null : null;
$mode = \is_array($arguments) ? $arguments[2] ?? null : null;
if (!\is_string($socketPath) || !\is_string($mode)) {
    exit(1);
}

$server = \stream_socket_server('unix://' . $socketPath);
if ($server === false) {
    exit(1);
}
echo "ready\n";

$connection = \stream_socket_accept($server, 10);
if ($connection === false) {
    exit(1);
}

$read = static function (int $length) use ($connection): string {
    $data = '';
    while (($missing = $length - \strlen($data)) > 0 && !\feof($connection)) {
        $data .= \fread($connection, $missing);
    }

    return $data;
};

$command = \stream_get_line($connection, 100, "\0");
if ($command === 'zPING') {
    \fwrite($connection, $mode === 'no-pong' ? "nope\0" : "PONG\0");
    exit(0);
}
if ($command !== 'zINSTREAM') {
    \fwrite($connection, "UNKNOWN COMMAND\0");
    exit(0);
}
if ($mode === 'limit' || $mode === 'early-ok') {
    \fwrite($connection, $mode === 'limit' ? "INSTREAM size limit exceeded. ERROR\0" : "stream: OK\0");
    \stream_socket_shutdown($connection, \STREAM_SHUT_WR);
    \usleep(50_000);
    exit(0);
}

$content = '';
while (true) {
    $header = \unpack('N', $read(4));
    $length = $header[1] ?? null;
    if (!\is_int($length) || $length === 0) {
        break;
    }
    $content .= $read($length);
}

switch ($mode) {
    case 'scan':
        // the hash proves that the content arrived unchanged
        \fwrite($connection, 'stream: ' . (\str_contains($content, 'inert-test-marker') ? 'Test.' . \md5($content) . ' FOUND' : 'OK') . "\0");
        break;
    case 'error':
        \fwrite($connection, "stream: Can't allocate memory ERROR\0");
        break;
    case 'cut-off':
        \fwrite($connection, 'stream: OK');
        break;
    case 'long':
        \fwrite($connection, \str_repeat('x', 10_000));
        break;
    case 'hang':
        \sleep(3);
        break;
    case 'trickle':
        // every single read is fast, the complete response is not
        for ($i = 0; $i < 30; ++$i) {
            @\fwrite($connection, 'x');
            \usleep(100_000);
        }
        break;
}
