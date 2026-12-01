<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Tests\Unit;

use PHPUnit\Framework\TestCase;
use voku\PhpSecurity\Sanitization\DataMasker;

final class DataMaskerTest extends TestCase
{
    public function testFalsyDataReturnsAsIs(): void
    {
        $masker = new DataMasker();

        self::assertSame('', $masker->mask(''));
        self::assertSame(null, $masker->mask(null));
        self::assertSame(false, $masker->mask(false));
        self::assertSame([], $masker->mask([]));
        self::assertSame(0, $masker->mask(0));
    }

    public function testNonStringScalarDataReturnsAsIs(): void
    {
        $masker = new DataMasker();

        self::assertSame(12345, $masker->mask(12345));
        self::assertSame(12.34, $masker->mask(12.34));
        self::assertSame(true, $masker->mask(true));
    }

    public function testPrintRMasking(): void
    {
        $masker = new DataMasker();

        $input1 = \print_r(['password' => '123456'], true);
        $expected1 = "Array\n(\n    [password] => XXX\n)\n";
        self::assertSame($expected1, $masker->mask($input1));

        $input2 = \print_r(['foo' => 'lall', 'password' => '123456', 'lall' => 'foo'], true);
        $expected2 = "Array\n(\n    [foo] => lall\n    [password] => XXX\n    [lall] => foo\n)\n";
        self::assertSame($expected2, $masker->mask($input2));

        $input3 = \print_r((object) ['foo' => 'lall', 'password' => '123456', 'lall' => 'foo'], true);
        $expected3 = "stdClass Object\n(\n    [foo] => lall\n    [password] => XXX\n    [lall] => foo\n)\n";
        self::assertSame($expected3, $masker->mask($input3));
    }

    public function testPrintRComplexKeys(): void
    {
        $masker = new DataMasker();

        $input1 = \print_r(['PASSWORD' => '123456', 'PWD_conf' => 'abcdef'], true);
        $expected1 = "Array\n(\n    [PASSWORD] => XXX\n    [PWD_conf] => XXX\n)\n";
        self::assertSame($expected1, $masker->mask($input1));

        $input2 = \print_r(['password_recovery' => 'reset', 'password' => 'reset'], true);
        $expected2 = "Array\n(\n    [password_recovery] => XXX\n    [password] => XXX\n)\n";
        self::assertSame($expected2, $masker->mask($input2));
    }

    public function testXmlMasking(): void
    {
        $masker = new DataMasker();

        // Empty tags remain unmasked
        $empty1 = '<XML><Password DataType="String"></Password></XML>';
        self::assertSame($empty1, $masker->mask($empty1));

        $empty2 = '<XML><Password></Password></XML>';
        self::assertSame($empty2, $masker->mask($empty2));

        // Masked XML
        $xml1 = '<XML><Password DataType="String">pa%24%25word</Password></XML>';
        self::assertSame('<XML><Password DataType="String">XXX</Password></XML>', $masker->mask($xml1));

        // Malformed XML
        $malformed1 = '<XML><Password DataType="String">password<Password>';
        self::assertSame('<XML><Password DataType="String">XXX<Password>', $masker->mask($malformed1));

        $malformed2 = '<XML><Password DataType="String">password</Pass>';
        self::assertSame('<XML><Password DataType="String">XXX</Pass>', $masker->mask($malformed2));

        // Nested XML
        $nested = '<XML><User><Password DataType="String">password</Password></User><Nested><User><Password>secret</Password></User></Nested></XML>';
        $expected = '<XML><User><Password DataType="String">XXX</Password></User><Nested><User><Password>XXX</Password></User></Nested></XML>';
        self::assertSame($expected, $masker->mask($nested));
    }

    public function testUrlParameterMasking(): void
    {
        $masker = new DataMasker();

        $url1 = 'https://foo.bar/?password=%F0%9F%98%80%F0%9F%98%81';
        self::assertSame('https://foo.bar/?password=XXX', $masker->mask($url1));

        $url2 = 'https://foo.bar/?password=secret&password=secret';
        self::assertSame('https://foo.bar/?password=XXX&password=XXX', $masker->mask($url2));

        $url3 = 'https://foo.bar/?user=john&token=12345&action=login';
        self::assertSame('https://foo.bar/?user=john&token=XXX&action=login', $masker->mask($url3));
    }

    public function testJsonMasking(): void
    {
        $masker = new DataMasker();

        $json1 = '{"password":"secret", "password_confirmation":"secret"}';
        self::assertSame('{"password":"XXX", "password_confirmation":"XXX"}', $masker->mask($json1));

        $json2 = '{"password": "secret", "password_confirmation": "secret"}';
        self::assertSame('{"password": "XXX", "password_confirmation": "XXX"}', $masker->mask($json2));

        $json3 = '{"card_number":"4444333322221111", "card_cvv":"123"}';
        self::assertSame('{"card_number":"4444333322221111", "card_cvv":"123"}', $masker->mask($json3));

        $nestedJson = '<User><Details>{"password":"secret"}</Details></User>';
        self::assertSame('<User><Details>{"password":"XXX"}</Details></User>', $masker->mask($nestedJson));
    }

    public function testCliParameterMasking(): void
    {
        $masker = new DataMasker();

        $cli = 'PWD="secret" PASSWORD="supersecret"';
        self::assertSame('PWD="XXX" PASSWORD="XXX"', $masker->mask($cli));

        $combined = 'PWD="secret" <Password>secret</Password> &password=secret';
        self::assertSame('PWD="XXX" <Password>XXX</Password> &password=XXX', $masker->mask($combined));
    }

    public function testArrayMasking(): void
    {
        $input = [
            'password' => 'superSecret',
            'level1' => [
                'level2' => [
                    'password' => 'deepSecret',
                    'normal' => 'value',
                ],
            ],
        ];

        $expected = [
            'password' => 'XXX',
            'level1' => [
                'level2' => [
                    'password' => 'XXX',
                    'normal' => 'value',
                ],
            ],
        ];

        self::assertSame($expected, DataMasker::maskData($input));
    }

    public function testCustomMaskAndSensitiveKeys(): void
    {
        $customMasker = new DataMasker(['CREDENTIAL', 'PIN'], '***REDACTED***');

        $input = [
            'pin' => '1234',
            'credential' => 'my-secret',
            'password' => 'not-in-custom-keys',
        ];

        $expected = [
            'pin' => '***REDACTED***',
            'credential' => '***REDACTED***',
            'password' => 'not-in-custom-keys',
        ];

        self::assertSame($expected, $customMasker->mask($input));
    }

    public function testStrictMaskerAndAutonomousValues(): void
    {
        $strict = DataMasker::createStrict();

        // Financial & Session keys in JSON
        $json = '{"card_number":"4444333322221111", "cvv":"123", "session_id":"sess_abc123", "ssn":"123-45-6789"}';
        $maskedJson = $strict->mask($json);
        self::assertIsString($maskedJson);
        self::assertStringContainsString('"card_number":"XXX"', $maskedJson);
        self::assertStringContainsString('"cvv":"XXX"', $maskedJson);
        self::assertStringContainsString('"session_id":"XXX"', $maskedJson);
        self::assertStringContainsString('"ssn":"XXX"', $maskedJson);

        // Autonomous Authorization Header
        $header = "GET /api HTTP/1.1\r\nAuthorization: Bearer secret-token-abc\r\nHost: example.com";
        $maskedHeader = $strict->mask($header);
        self::assertIsString($maskedHeader);
        self::assertStringContainsString('Authorization: Bearer XXX', $maskedHeader);
        self::assertStringNotContainsString('secret-token-abc', $maskedHeader);

        // Autonomous PEM Private Key
        $pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Y...\n-----END RSA PRIVATE KEY-----";
        $maskedPem = $strict->mask($pem);
        self::assertSame('-----BEGIN RSA PRIVATE KEY----- XXX -----END RSA PRIVATE KEY-----', $maskedPem);

        // Autonomous JWT Token
        $jwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
        $maskedJwt = $strict->mask('Token: ' . $jwt);
        self::assertSame('Token: XXX', $maskedJwt);
    }
    public function testCustomMaskIsLiteralInStructuredAndTextValues(): void
    {
        $masker = new DataMasker(['PASSWORD'], '$1\\redacted');

        self::assertSame(['password' => '$1\\redacted'], $masker->mask(['password' => 'secret']));
        self::assertSame('https://example.test/?password=$1\\redacted', $masker->mask('https://example.test/?password=secret'));
        self::assertSame('{"password":"$1\\redacted"}', $masker->mask('{"password":"secret"}'));
    }

    public function testJsonEscapedQuotesAreMaskedCompletely(): void
    {
        $json = \json_encode(['password' => 'prefix"sensitive-suffix', 'other' => 'visible'], \JSON_THROW_ON_ERROR);
        self::assertSame('{"password":"XXX","other":"visible"}', (new DataMasker())->mask($json));
    }

    public function testWordBoundaryPreventsMaskingOrdinaryWordsWithPassOrAuthPrefixes(): void
    {
        $masker = new DataMasker();

        $input = [
            'author' => 'Alice',
            'AUTHOR' => 'Alice',
            'author_id' => 42,
            'authorized' => true,
            'passed' => 'yes',
            'passport' => 'DE123456',
            'auth' => 'secret-auth',
            'auth_token' => 'tok',
            'authToken' => 'tok2',
            'passphrase' => 'correct-horse-battery-staple',
        ];
        self::assertSame([
            'author' => 'Alice',
            'AUTHOR' => 'Alice',
            'author_id' => 42,
            'authorized' => true,
            'passed' => 'yes',
            'passport' => 'DE123456',
            'auth' => 'XXX',
            'auth_token' => 'XXX',
            'authToken' => 'XXX',
            'passphrase' => 'XXX',
        ], $masker->mask($input));

        self::assertSame(
            '{"author":"Alice","AUTHOR":"Alice","passed":true,"authToken":"XXX"}',
            $masker->mask('{"author":"Alice","AUTHOR":"Alice","passed":true,"authToken":"secret"}'),
        );
        self::assertSame(
            'author="Alice" passed="yes" auth_token="XXX" --password="XXX" -auth-token="XXX" DB_PASSWORD="XXX" MYSQL_PWD="XXX" --db_password="XXX"',
            $masker->mask('author="Alice" passed="yes" auth_token="secret" --password="secret" -auth-token="secret" DB_PASSWORD="secret" MYSQL_PWD="secret" --db_password="secret"'),
        );
        self::assertSame(
            ['AUTHKey' => 'XXX', 'PASSWORDHASH' => 'XXX', 'SECRETKEY' => 'XXX'],
            $masker->mask(['AUTHKey' => 'v1', 'PASSWORDHASH' => 'v2', 'SECRETKEY' => 'v3']),
        );
        self::assertSame(
            "Array\n(\n    [author] => Alice\n    [passed] => yes\n    [authToken] => XXX\n)\n",
            $masker->mask(\print_r(['author' => 'Alice', 'passed' => 'yes', 'authToken' => 'secret'], true)),
        );
        self::assertSame(
            '<author>Alice</author><password>XXX</other><password_confirmation>XXX</password_confirmation><authToken>XXX</authToken>',
            $masker->mask('<author>Alice</author><password>secret</other><password_confirmation>secret</password_confirmation><authToken>secret</authToken>'),
        );
    }

    public function testLargeJsonAndPrintRInputsDoNotHitPcreLimits(): void
    {
        $masker = new DataMasker();
        $longSecret = \str_repeat('a\\"', 6000);
        $json = '{"user":"alice","password":"' . $longSecret . '"}';
        self::assertSame('{"user":"alice","password":"XXX"}', $masker->mask($json));

        $padded = '[' . \str_repeat(' ', 30_000) . 'password => 123';
        self::assertSame($padded, $masker->mask($padded));
    }

    public function testJsonNonStringSensitiveValuesAreMasked(): void
    {
        $strict = DataMasker::createStrict();

        $json = '{"pin": 1234, "otp": 987654, "secret": true, "token": null, "count": 5}';
        self::assertSame(
            '{"pin": "XXX", "otp": "XXX", "secret": "XXX", "token": "XXX", "count": 5}',
            $strict->mask($json),
        );
    }

}
