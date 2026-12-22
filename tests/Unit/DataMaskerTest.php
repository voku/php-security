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

    public function testPrefixedAndHeaderStyleSensitiveKeysAreMaskedInEveryFormat(): void
    {
        $masker = new DataMasker();

        self::assertSame(
            [
                'current_password' => 'XXX',
                'new_password' => 'XXX',
                'newPassword' => 'XXX',
                'userpassword' => 'XXX',
                'db_password' => 'XXX',
                'client_secret' => 'XXX',
                'x-api-key' => 'XXX',
                'X-Api-Key' => 'XXX',
                'api-key' => 'XXX',
                'Authorization' => 'XXX',
                'Proxy-Authorization' => 'XXX',
                'Cookie' => 'XXX',
                'Set-Cookie' => 'XXX',
                'oauth_token' => 'XXX',
                'mysql-pwd' => 'XXX',
                'user.password' => 'XXX',
                'username' => 'alice',
            ],
            $masker->mask([
                'current_password' => 'Hunter2!',
                'new_password' => 'S3cret!',
                'newPassword' => 'S3cret!',
                'userpassword' => 'S3cret!',
                'db_password' => 'S3cret!',
                'client_secret' => 'cs',
                'x-api-key' => 'sk_live_1',
                'X-Api-Key' => 'sk_live_2',
                'api-key' => 'sk_live_3',
                'Authorization' => 'Basic dXNlcjpwYXNz',
                'Proxy-Authorization' => 'Basic dXNlcjpwYXNz',
                'Cookie' => 'PHPSESSID=abc',
                'Set-Cookie' => 'PHPSESSID=abc; HttpOnly',
                'oauth_token' => 'tok',
                'mysql-pwd' => 'pw',
                'user.password' => 'pw',
                'username' => 'alice',
            ]),
        );

        self::assertSame(
            '{"new_password":"XXX","client_secret":"XXX","x-api-key":"XXX","Authorization":"XXX","user":"alice"}',
            $masker->mask('{"new_password":"S3cret!","client_secret":"cs","x-api-key":"k","Authorization":"Bearer t","user":"alice"}'),
        );
        self::assertSame(
            '/reset?user=alice&new_password=XXX&client_secret=XXX&x-api-key=XXX&user[password]=XXX&user%5Bnew_password%5D=XXX&a[b][password]=XXX',
            $masker->mask('/reset?user=alice&new_password=S3cret!&client_secret=cs&x-api-key=k&user[password]=pw&user%5Bnew_password%5D=pw&a[b][password]=pw'),
        );
        self::assertSame(
            '<new_password>XXX</new_password><ClientSecret>XXX</ClientSecret>',
            $masker->mask('<new_password>pw</new_password><ClientSecret>cs</ClientSecret>'),
        );
        self::assertSame(
            "Array\n(\n    [x-api-key] => XXX\n    [Authorization] => XXX\n)\n",
            $masker->mask(\print_r(['x-api-key' => 'k', 'Authorization' => 'Basic abc'], true)),
        );
    }

    public function testTextFormatsSeenInRealLogsAreMasked(): void
    {
        $masker = new DataMasker();

        // Raw query strings and form bodies, OAuth fragments, unquoted and single-quoted KEY=value.
        self::assertSame('password=XXX&user=bob', $masker->mask('password=hunter2&user=bob'));
        self::assertSame('https://app/cb#access_token=XXX', $masker->mask('https://app/cb#access_token=abc123'));
        self::assertSame(
            "DB_PASSWORD=XXX --password=XXX DB_PASSWORD='XXX' DEBUG=true",
            $masker->mask("DB_PASSWORD=hunter2 --password=hunter2 DB_PASSWORD='hunter2' DEBUG=true"),
        );
        // URL values inside JSON stop at the closing quote and keep the JSON intact.
        self::assertSame(
            '{"url":"https://x/cb?token=XXX","status":200,"user":"bob"}',
            $masker->mask('{"url":"https://x/cb?token=abc","status":200,"user":"bob"}'),
        );

        // Namespaced XML (WS-Security) and values longer than any fixed cap.
        self::assertSame(
            '<wsse:Password Type="x">XXX</wsse:Password><ns1:password>XXX</ns1:password>',
            $masker->mask('<wsse:Password Type="x">hunter2</wsse:Password><ns1:password>hunter2</ns1:password>'),
        );
        self::assertSame('<token>XXX</token>', $masker->mask('<token>' . \str_repeat('A', 9000) . 'TAIL</token>'));

        // Raw HTTP header lines with any authorization scheme.
        self::assertSame(
            "X-Api-Key: XXX\nCookie: XXX\nAuthorization: token XXX\nAuthorization: XXX\nAuthorization: Bearer XXX\nHost: x",
            $masker->mask("X-Api-Key: sk_live_123\nCookie: laravel_session=abc; XSRF-TOKEN=def\nAuthorization: token ghp_abc\nAuthorization: AWS4-HMAC-SHA256 Credential=a, Signature=b\nAuthorization: Bearer xyz\nHost: x"),
        );

        // JSON arrays/objects as values, and JSON escaped inside JSON.
        self::assertSame(
            '{"api_keys":"XXX","secret":"XXX","password": "XXX","ok":1}',
            $masker->mask('{"api_keys":["k1","k2"],"secret":{"a":"b"},"password": ["a"],"ok":1}'),
        );
        self::assertSame(
            '{"data":"{\"password\":\"XXX\",\"x\":\"y\"}","n":"{\"password\":\"XXX\"}"}',
            $masker->mask('{"data":"{\"password\":\"hunter2\",\"x\":\"y\"}","n":"{\"password\":\"a\\\\\\"b\"}"}'),
        );

        // Credentials in URL userinfo and curl -u.
        self::assertSame(
            'mysql://root:XXX@db/app curl -u admin:XXX https://x',
            $masker->mask('mysql://root:hunter2@db/app curl -u admin:hunter2 https://x'),
        );
    }

    public function testPrintRValuesAreMaskedCompletely(): void
    {
        $masker = new DataMasker();

        self::assertSame(
            "Array\n(\n    [password] => XXX\n    [p2] => 1\n    [pass_x] => XXX\n    [ok] => v\n)\n",
            $masker->mask(\print_r(['password' => 'hun)ter2', 'p2' => 1, 'pass_x' => 'hu[nter2', 'ok' => 'v'], true)),
        );
        // a key with "[" keeps the continuation lines of its value
        self::assertSame(
            "Array\n(\n    [a[password] => XXX\n    [ok] => v\n)\n",
            $masker->mask(\print_r(['a[password' => "first\nSECOND_SECRET", 'ok' => 'v'], true)),
        );
        self::assertSame(
            "Array\n(\n    [private_key] => XXX\n    [ok] => v\n)\n",
            $masker->mask(\print_r(['private_key' => "-----BEGIN PRIVATE KEY-----\nMIIEvQ\n-----END PRIVATE KEY-----", 'ok' => 'v'], true)),
        );
        $nested = $masker->mask(\print_r(['secret' => ['a' => 'leak1', 'b' => ['c' => 'leak2']], 'ok' => 'v'], true));
        self::assertIsString($nested);
        self::assertStringNotContainsString('leak', $nested);
        self::assertStringContainsString('[ok] => v', $nested);
    }

    public function testObjectsAndExtendedKeysAreMasked(): void
    {
        $masker = new DataMasker();
        $masked = $masker->mask(['data' => \json_decode('{"password":"x","n":{"token":"y","ok":1}}', false, 512, \JSON_THROW_ON_ERROR)]);
        self::assertIsArray($masked);
        self::assertEquals((object) ['password' => 'XXX', 'n' => (object) ['token' => 'XXX', 'ok' => 1]], $masked['data']);

        $serializable = new class implements \JsonSerializable {
            public function jsonSerialize(): mixed
            {
                return ['client_secret' => 'cs', 'name' => 'app'];
            }
        };
        self::assertSame(['client_secret' => 'XXX', 'name' => 'app'], $masker->mask($serializable));

        $keys = ['credentials', 'APP_KEY', 'encryption_key', 'signature', 'sig', 'X-Amz-Signature', 'code_verifier', 'laravel_session',
            'remember_web_59ba', 'Ocp-Apim-Subscription-Key', 'passwort', 'pw'];
        $masked = DataMasker::createStrict()->mask(\array_fill_keys($keys, 'v') + ['signal' => 'keep', 'sign' => 'keep', 'pwned' => 'keep']);
        self::assertSame(\array_fill_keys($keys, 'XXX') + ['signal' => 'keep', 'sign' => 'keep', 'pwned' => 'keep'], $masked);
    }

    public function testDumpAndConfigFormatsAreMasked(): void
    {
        $masker = new DataMasker();

        self::assertSame(
            "array (\n  'password' => 'XXX',\n  'token' => \n  'XXX',\n  'ok' => 'v',\n)",
            $masker->mask(\var_export(['password' => 'S3C\'RET', 'token' => ['a' => 'L1', 'b' => ['L2']], 'ok' => 'v'], true)),
        );
        $serialized = $masker->mask(\serialize(['password' => 'S3CRET', 'pin' => 1234, 'ok' => 'v']));
        self::assertIsString($serialized);
        self::assertSame(['password' => 'XXX', 'pin' => 1234, 'ok' => 'v'], \unserialize($serialized));
        self::assertSame(
            "array(2) {\n  'password' =>\n  'XXX'\n  'user' =>\n  string(3) \"bob\"\n}\n",
            $masker->mask("array(2) {\n  'password' =>\n  string(10) \"multi\nline\"\n  'user' =>\n  string(3) \"bob\"\n}\n"),
        );
        self::assertSame(
            "array(2) {\n  [\"n\"]=>\n  array(1) {\n    [\"token\"]=>XXX\n  }\n  [\"user\"]=>\n  string(3) \"bob\"\n}\n",
            $masker->mask("array(2) {\n  [\"n\"]=>\n  array(1) {\n    [\"token\"]=>\n    string(1) \"t\"\n  }\n  [\"user\"]=>\n  string(3) \"bob\"\n}\n"),
        );

        self::assertSame(
            "password = XXX\ndb_password = \"XXX\"\nif (\$password == \$x) password => 1",
            $masker->mask("password = S3CRET\ndb_password = \"S3CRET\"\nif (\$password == \$x) password => 1"),
        );
        self::assertSame(
            'DefaultEndpointsProtocol=https;AccountName=x;AccountKey=XXX;EndpointSuffix=core.windows.net',
            $masker->mask('DefaultEndpointsProtocol=https;AccountName=x;AccountKey=S3CRETKEY==;EndpointSuffix=core.windows.net'),
        );
        self::assertSame('user=bob|password=XXX params:password=XXX', $masker->mask('user=bob|password=S3CRET params:password=S3CRET2'));
        self::assertSame('?sv=2020&sig=XXX&X-Amz-Signature=XXX', $masker->mask('?sv=2020&sig=S3CRETSIG&X-Amz-Signature=abc'));
        self::assertSame(
            "users:\n  - password: XXX\n  - name: bob\n\"api_key\": XXX\n'api_key': XXX\n  \"password\": \"XXX\",\n  \"ok\": 1",
            $masker->mask("users:\n  - password: S3CRET\n  - name: bob\n\"api_key\": x1\n'api_key': x2\n  \"password\": \"j\",\n  \"ok\": 1"),
        );
        self::assertSame(
            '<Password>XXX</Password><Password />visible',
            $masker->mask('<Password><![CDATA[S3CRET]]></Password><Password />visible'),
        );
        self::assertSame(
            '{"body":"{\"secret\":\"XXX\",\"token\":\"XXX\",\"ok\":\"v\"}"}',
            $masker->mask('{"body":"{\"secret\":[\"S3CRET\",\"b\"],\"token\":{\"a\":\"S3CRET2\"},\"ok\":\"v\"}"}'),
        );
    }

    public function testCommandLineDebugOutputAndUrlCredentialsAreMasked(): void
    {
        $masker = new DataMasker();

        self::assertSame(
            "> Authorization: Bearer XXX\n> X-Api-Key: XXX\n< HTTP/1.1 200",
            $masker->mask("> Authorization: Bearer S3CRET\n> X-Api-Key: S3CRET2\n< HTTP/1.1 200"),
        );
        self::assertSame(
            "curl -H 'X-Api-Key: XXX' -H \"Authorization: Bearer XXX\" https://api/x -d visible",
            $masker->mask("curl -H 'X-Api-Key: S3CRET' -H \"Authorization: Bearer S3\" https://api/x -d visible"),
        );
        self::assertSame("curl -u 'admin:XXX' https://x --user=bob:XXX", $masker->mask("curl -u 'admin:S3 CRET' https://x --user=bob:pw2"));
        self::assertSame('REDIS_URL=redis://:XXX@redis.local:6379/0', $masker->mask('REDIS_URL=redis://:S3CRETPW@redis.local:6379/0'));
        self::assertSame(
            'mysql://root:XXX@db:3306/app and https://host:8443/@alice',
            $masker->mask('mysql://root:p@SS3CRET@db:3306/app and https://host:8443/@alice'),
        );

        $strict = DataMasker::createStrict();
        self::assertSame(
            '-----BEGIN PGP PRIVATE KEY BLOCK----- XXX -----END PGP PRIVATE KEY BLOCK-----',
            $strict->mask("-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBF\n-----END PGP PRIVATE KEY BLOCK-----"),
        );
        $truncated = $strict->mask("-----BEGIN PRIVATE KEY-----\nMIIEvQtruncated");
        self::assertIsString($truncated);
        self::assertStringNotContainsString('MIIEvQ', $truncated);
        self::assertSame(
            '{"h":"Authorization: Bearer XXX","ok":"visible"}',
            $strict->mask('{"h":"Authorization: Bearer abc","ok":"visible"}'),
        );
        // Autonomous rules work without any configured keys.
        self::assertSame('x Authorization: Bearer XXX', (new DataMasker([], 'XXX', true))->mask('x Authorization: Bearer abc'));
    }

    public function testMaskingDoesNotSwallowNeighbouringText(): void
    {
        $masker = new DataMasker();

        self::assertSame(
            'login failed ctx=Array (     [password] => XXX     [user] => bob     [ip] => 10.0.0.1 )  request_id=42',
            $masker->mask('login failed ctx=Array (     [password] => abc     [user] => bob     [ip] => 10.0.0.1 )  request_id=42'),
        );
        self::assertSame("[token] => XXX\nGET /home 200\nuser=bob", $masker->mask("[token] => abc\nGET /home 200\nuser=bob"));
    }

    public function testSecretsInsideJsonEscapedMultiLineTextAreMasked(): void
    {
        $request = "POST /v1 HTTP/1.1\r\nHost: api.stripe.com\r\nAuthorization: Bearer sk_live_S3cret\r\nX-Api-Key: S3cretKey\r\nAccept: */*";
        $expected = '{"request":"POST \/v1 HTTP\/1.1\r\nHost: api.stripe.com\r\nAuthorization: Bearer XXX\r\nX-Api-Key: XXX\r\nAccept: *\/*"}';
        foreach ([new DataMasker(), DataMasker::createStrict()] as $masker) {
            self::assertSame($expected, $masker->mask(\json_encode(['request' => $request], \JSON_THROW_ON_ERROR)));
        }

        $masker = new DataMasker();
        self::assertSame(
            '{"message":"Connecting with\npassword=XXX user=bob"}',
            $masker->mask(\json_encode(['message' => "Connecting with\npassword=S3cret user=bob"], \JSON_THROW_ON_ERROR)),
        );
        $cmd = $masker->mask(\json_encode(['cmd' => 'export DB_PASSWORD="S3cret" && mysqldump --password="S3cret" x'], \JSON_THROW_ON_ERROR));
        self::assertIsString($cmd);
        self::assertSame(['cmd' => 'export DB_PASSWORD="XXX" && mysqldump --password="XXX" x'], \json_decode($cmd, true, 512, \JSON_THROW_ON_ERROR));
        self::assertSame('{"dsn":"mysql:\/\/root:XXX@db\/app"}', $masker->mask('{"dsn":"mysql:\/\/root:S3cret@db\/app"}'));
    }

    public function testVarDumpNestedBlocksAndObjectPropertiesAreMasked(): void
    {
        $masker = new DataMasker();

        $native = "array(3) {\n  [\"api_keys\"]=>\n  array(1) {\n    [0]=>\n    string(3) \"sk1\"\n  }\n  [\"o\"]=>\n  object(stdClass)#2 (1) {\n    [\"password\"]=>\n    string(2) \"S3\"\n  }\n  [\"ok\"]=>\n  string(1) \"v\"\n}\n";
        self::assertSame(
            "array(3) {\n  [\"api_keys\"]=>XXX\n  [\"o\"]=>\n  object(stdClass)#2 (1) {\n    [\"password\"]=>XXX\n  }\n  [\"ok\"]=>\n  string(1) \"v\"\n}\n",
            $masker->mask($native),
        );

        $xdebug = "array(2) {\n  'api_keys' =>\n  array(2) {\n    [0] =>\n    string(3) \"sk1\"\n  }\n  'ok' =>\n  string(1) \"v\"\n}";
        self::assertSame("array(2) {\n  'api_keys' =>\n  'XXX'\n  'ok' =>\n  string(1) \"v\"\n}", $masker->mask($xdebug));

        $object = "class Foo#1 (2) {\n  protected \$password =>\n  string(6) \"S3cret\"\n  public \$name =>\n  string(3) \"bob\"\n}";
        self::assertSame("class Foo#1 (2) {\n  protected \$password =>\n  'XXX'\n  public \$name =>\n  string(3) \"bob\"\n}", $masker->mask($object));
    }

    public function testSerializedDataIsMaskedStructurally(): void
    {
        $masker = new DataMasker();
        $masked = $masker->mask(\serialize([
            'grant_type' => 'password',
            'username' => 'bob',
            'list' => ['email', 'password', 'remember'],
            'api_keys' => ['k1', 'k2'],
            'note' => 'url ?token=abc',
            'o' => (object) ['secret' => 's'],
        ]));
        self::assertIsString($masked);
        self::assertEquals([
            'grant_type' => 'password',
            'username' => 'bob',
            'list' => ['email', 'password', 'remember'],
            'api_keys' => 'XXX',
            'note' => 'url ?token=XXX',
            'o' => (object) ['secret' => 'XXX'],
        ], \unserialize($masked));
    }

    public function testConfigAndCommandLineCredentialsAreMasked(): void
    {
        $masker = new DataMasker();

        self::assertSame(
            "password = XXX\nServer=x;Password=XXX;Database=d\nAuthorization = Bearer XXX\nnext=1",
            $masker->mask("password = correct horse battery staple\nServer=x;Password=S3 cret;Database=d\nAuthorization = Bearer S3cret\nnext=1"),
        );
        self::assertSame(
            "define( 'DB_PASSWORD', 'XXX' ); define('NONCE_KEY', 'XXX'); define('AUTH_SALT', 'XXX'); define('WP_DEBUG', true);",
            $masker->mask("define( 'DB_PASSWORD', 'S3cretWP' ); define('NONCE_KEY', 'k'); define('AUTH_SALT', 's'); define('WP_DEBUG', true);"),
        );
        self::assertSame(
            'curl https://api.stripe.com -u XXX: -d x; mysql -uroot -pXXX db; tool --password XXX --client-secret XXX --verbose',
            $masker->mask('curl https://api.stripe.com -u sk_live_S3cret: -d x; mysql -uroot -pS3cret db; tool --password S3cret --client-secret "S3 c" --verbose'),
        );
        self::assertSame(
            "db:\n  password: XXX\n  user: bob",
            $masker->mask("db:\n  password: |\n    S3cretLine1\n    S3cretLine2\n  user: bob"),
        );
        self::assertSame("DB_PASSWORD='XXX' X=1", $masker->mask("DB_PASSWORD='qcc'\\''ddtjc' X=1"));
    }

    public function testLongTokensAndInvalidUtf8DoNotLoseTheMessage(): void
    {
        $masker = new DataMasker();

        $big = '{"file":"' . \str_repeat('0123456789abcdef', 50_000) . '"}';
        self::assertSame($big, $masker->mask($big));
        $blob = 'blob=' . \str_repeat('Ab0_-', 110_000) . ' token=abc';
        self::assertSame(\substr($blob, 0, -3) . 'XXX', $masker->mask($blob));

        self::assertSame("f\xFCr M\xFCller password=XXX", $masker->mask("f\xFCr M\xFCller password=abc"));
        self::assertSame("f\xFCr M\xFCller", (new DataMasker([]))->mask("f\xFCr M\xFCller"));
    }

    public function testHostileSerializedLengthsDoNotThrow(): void
    {
        $masker = new DataMasker();

        self::assertSame('a:1:{s:99999999999999999999:"x";}', $masker->mask('a:1:{s:99999999999999999999:"x";}'));
        self::assertSame(
            ['q' => 'a:1:{s:1:"x";s:9223372036854775807:"";}'],
            DataMasker::maskData(['q' => 'a:1:{s:1:"x";s:9223372036854775807:"";}']),
        );
    }

    public function testRound5LeaksAndOverMaskingAreFixed(): void
    {
        $masker = new DataMasker();

        // INI lines inside JSON strings stop at the end of the JSON string.
        $json = '{"message":"Config loaded\npassword = hunter2","level":"info","user":"bob"}';
        self::assertSame('{"message":"Config loaded\npassword = XXX","level":"info","user":"bob"}', $masker->mask($json));

        // Braces inside var_dump strings do not end the nested block early.
        $xdebug = "array(3) {\n  'credentials' =>\n  array(3) {\n    'user' =>\n    string(3) \"bob\"\n    'password' =>\n    string(12) \"Pa}ss-S3CRET\"\n    'note' =>\n    string(7) \"S3CRET2\"\n  }\n  'after' =>\n  string(1) \"v\"\n}";
        self::assertSame("array(3) {\n  'credentials' =>\n  'XXX'\n  'after' =>\n  string(1) \"v\"\n}", $masker->mask($xdebug));

        // serialize() output embedded in a JSON string.
        self::assertSame(
            '{"session":"a:2:{s:8:\"password\";s:3:\"XXX\";s:4:\"user\";s:3:\"bob\";}"}',
            $masker->mask('{"session":"a:2:{s:8:\"password\";s:6:\"S3CRET\";s:4:\"user\";s:3:\"bob\";}"}'),
        );

        // -u and -p are only treated as credentials for curl / mysql clients.
        foreach (['sudo -u www-data: php', 'date -u +%s: 1700', 'INFO mysql replication -pause requested'] as $benign) {
            self::assertSame($benign, $masker->mask($benign));
        }
        self::assertSame('mysql -h db -uroot -pXXX app', $masker->mask('mysql -h db -uroot -pS3cret app'));
        self::assertSame('curl -s -u bob:XXX https://x -u eve:XXX', $masker->mask('curl -s -u bob:pw https://x -u eve:pw2'));
    }

    public function testPrefixMatchingKeepsOrdinaryWordsVisible(): void
    {
        $masker = new DataMasker();
        $input = [
            'compass' => 'north',
            'bypass_cache' => '1',
            'myAuthor' => 'Alice',
            'co_author' => 'Bob',
            'passport' => 'DE123456',
            'surpassed' => 'yes',
        ];
        self::assertSame($input, $masker->mask($input));

        $strict = DataMasker::createStrict();
        self::assertSame(
            ['ping' => 'pong', 'span' => 'x', 'user_pin' => 'XXX', 'newPin' => 'XXX', 'card_cvv' => 'XXX'],
            $strict->mask(['ping' => 'pong', 'span' => 'x', 'user_pin' => '1234', 'newPin' => '1234', 'card_cvv' => '123']),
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

    public function testBlocksWithoutEndAreMaskedToTheEndOfTheInput(): void
    {
        $masker = new DataMasker();

        // e.g. truncated log lines: the value cannot be told apart from what follows it
        self::assertSame('<password>XXX', $masker->mask('<password>abc<![CDATA[secret'));
        self::assertSame('{"password": "XXX"', $masker->mask('{"password": {"old": "secret1", "new": "sec'));
        self::assertSame('{"body":"{\\"password\\":\\"XXX\\"', $masker->mask('{"body":"{\\"password\\":[\\"secret1\\",\\"sec'));
        self::assertSame('[password] => XXX', $masker->mask("[password] => Array\n(\n    [0] => secret1\n    [1] => sec"));
        self::assertSame('[password] => XXX', $masker->mask("[password] => array(2) {\n  [0]=>\n  string(7) \"secret1\""));
        self::assertSame("'password' => 'XXX'", $masker->mask("'password' => array (\n  0 => 'secret1',\n  1 => 'sec"));
        self::assertSame("'password' => 'XXX'", $masker->mask("'password' => string(6) \"secr"));

        // complete blocks keep what follows them
        self::assertSame('<password>XXX</password> ok', $masker->mask('<password>abc<![CDATA[secret]]></password> ok'));
        self::assertSame('{"password": "XXX", "user": "bob"}', $masker->mask('{"password": {"old": "secret1"}, "user": "bob"}'));
        self::assertSame(
            'curl -u alice:XXX https://a curl -u bob:XXX https://b',
            $masker->mask('curl -u alice:secret1 https://a curl -u bob:secret2 https://b'),
        );
        self::assertSame('mysql -u root mysql -pXXX', $masker->mask('mysql -u root mysql -pS3cret'));

        // a long command line is still masked (and not replaced as a whole, because of a PCRE limit)
        $data = \str_repeat('a', 100_000);
        self::assertSame(
            'curl -d ' . $data . ' -u bob:XXX https://a; curl -u XXX: -d ' . $data,
            $masker->mask('curl -d ' . $data . ' -u bob:secret1 https://a; curl -u sk_live_S3cret: -d ' . $data),
        );
        $options = \str_repeat(' --compress', 10_000);
        self::assertSame('mysqldump' . $options . ' -pXXX db', $masker->mask('mysqldump' . $options . ' -pS3cret db'));
    }

    public function testManyBlocksWithoutEndNeedLinearTime(): void
    {
        $masker = DataMasker::createStrict();
        $units = [
            '<password>a<![CDATA[',
            '"password": [',
            '\\"password\\": [',
            '[password] => Array (',
            "'password' => array(1) {",
            "'password' => string(1) \"",
            'mysql -u"password":',
            'mysql curl -u ',
            'mysql -p ',
            'mysql -a mysql ',
        ];

        // every start searched the rest of the input again: about 2 seconds per unit, now a few milliseconds
        $start = \hrtime(true);
        foreach ($units as $unit) {
            $masker->mask(\str_repeat($unit, \intdiv(131_072, \strlen($unit))) . 'x');
        }
        // the value of a print_r() line searched the rest of the line for the next key at every " ["
        $masker->mask('[password] => ' . \str_repeat('"password": [', 40_000));
        self::assertLessThan(4.0, (\hrtime(true) - $start) / 1e9);
    }

    public function testManyKeysWithoutValueNeedLinearTime(): void
    {
        $masker = new DataMasker();

        // every key searched the rest of the input again: many seconds, now a few milliseconds
        $start = \hrtime(true);
        foreach (['pass-' => ':"x', 'pass_' => "='", 'api_key' => '=\\"', 'a[' => '=', 'pass[' => '=x'] as $key => $end) {
            $text = 'a ' . \str_repeat($key, \intdiv(131_072, \strlen($key))) . $end;
            self::assertTrue($masker->mask($text) === $text, $key);
        }
        self::assertLessThan(4.0, (\hrtime(true) - $start) / 1e9);

        // a value behind them is still masked
        $keys = \str_repeat('pass-', 10_000);
        self::assertSame($keys . 'word="XXX"', $masker->mask($keys . 'word="secret1"'));
        self::assertSame($keys . "word='XXX'", $masker->mask($keys . "word='secret1'"));
        self::assertSame($keys . 'word api_key=\\"XXX\\"', $masker->mask($keys . 'word api_key=\\"secret1\\"'));
        self::assertSame('author.password="XXX" password.length="8"', $masker->mask('author.password="secret1" password.length="8"'));
        $keys = \str_repeat('user[', 10_000);
        self::assertSame($keys . 'password]=XXX&a[b]=1', $masker->mask($keys . 'password]=secret1&a[b]=1'));
        self::assertSame('a%5B' . \str_repeat('b%5D%5B', 100) . 'password%5D=XXX', $masker->mask('a%5B' . \str_repeat('b%5D%5B', 100) . 'password%5D=secret1'));
    }

    public function testOwnKeysWithSpecialCharactersAreMasked(): void
    {
        self::assertSame('credentials[pin]=XXX', (new DataMasker(['credentials[pin]']))->mask('credentials[pin]=secret1'));
        self::assertSame('credentials%5Bpin%5D=XXX', (new DataMasker(['credentials%5Bpin%5D']))->mask('credentials%5Bpin%5D=secret1'));

        // also if another key is a part of it
        foreach (['secret.value', 'secret value', "secret\u{fc}"] as $key) {
            $masker = new DataMasker(['secret', $key]);
            self::assertSame($key . '="XXX"', $masker->mask($key . '="secret1"'));
            self::assertSame($key . "='XXX'", $masker->mask($key . "='secret1'"));
            self::assertSame('{"cmd":"' . $key . '=\\"XXX\\""}', $masker->mask('{"cmd":"' . $key . '=\\"secret1\\""}'));
        }
    }

    public function testSensitiveWordAnywhereInAnArrayKeyIsMasked(): void
    {
        $long = \str_repeat('segment_', 12) . 'password';
        $masked = [
            'user[password]', 'form[api_key]', 'form[api][key]', 'x[password][0]', 'pass[]', 'user password', 'password.hash',
            'api.key', 'api key', 'newPass', 'user2pwd', $long,
        ];
        $kept = [
            'user[name]', 'form[compass]', 'items[0][passenger]', 'bypass[mode]', 'co_author', 'author.name', 'api[monkey]',
            'signal', "pass\u{e9}", "\u{e9}pass", "\xE9\xFF", 'grüße',
        ];

        $input = \array_fill_keys([...$masked, ...$kept], 'fixture');
        $expected = \array_fill_keys($masked, 'XXX') + \array_fill_keys($kept, 'fixture');
        self::assertSame($expected, (new DataMasker())->mask($input));
        self::assertEquals((object) $expected, (new DataMasker())->mask((object) $input));

        self::assertSame(
            ['card[pin]' => 'XXX', 'shipping[method]' => 'standard'],
            DataMasker::createStrict()->mask(['card[pin]' => '0000', 'shipping[method]' => 'standard']),
        );
        self::assertSame(
            ['client.secret[v2]' => 'XXX', 'my credit card' => 'XXX', 'clientXsecret' => 'kept', 'password' => 'kept'],
            (new DataMasker(['client.secret', 'credit card']))
                ->mask(['client.secret[v2]' => 'a', 'my credit card' => 'b', 'clientXsecret' => 'kept', 'password' => 'kept']),
        );

        // own keys with a special character next to the separator
        self::assertSame(
            ['app_access_密码' => 'XXX', 'xsecret_.value' => 'XXX', 'access' => 'kept'],
            (new DataMasker(['access_密码', 'secret_.value']))
                ->mask(['app_access_密码' => 'a', 'xsecret_.value' => 'b', 'access' => 'kept']),
        );

        // the JIT of PCRE 10.45 and 10.46 missed the second key
        self::assertSame(
            ['my_access_xy' => 'XXX', 'my_secret_value' => 'XXX', 'secret' => 'kept'],
            (new DataMasker(['access_xy', 'secret_value']))->mask(['my_access_xy' => 'a', 'my_secret_value' => 'b', 'secret' => 'kept']),
        );
    }

    public function testVeryLongArrayKeysNeedLinearTime(): void
    {
        $start = \hrtime(true);
        foreach (['ab_', 'aB', 'passw', 'api_', 'api[', 'authX', '['] as $unit) {
            $key = \str_repeat($unit, \intdiv(1_048_576, \strlen($unit)));
            self::assertSame([$key . 'x' => 'v'], (new DataMasker(['API_KEY', 'PASSWORD', 'AUTHOR']))->mask([$key . 'x' => 'v']));
            self::assertSame([$key . '[password]' => 'XXX'], DataMasker::createStrict()->mask([$key . '[password]' => 'v']));
            self::assertSame([$key . 'x-n' => 'v'], (new DataMasker(['_TOKEN', 'API__KEN']))->mask([$key . 'x-n' => 'v']));
        }
        self::assertLessThan(4.0, (\hrtime(true) - $start) / 1e9);
    }

    public function testSharedAndCyclicObjectsAreMaskedOnce(): void
    {
        $shared = new \stdClass();
        $shared->password = 'fixture';
        $node = $shared;
        for ($i = 0; $i < 40; ++$i) {
            $node = (object) ['left' => $node, 'right' => $node];
        }

        $cycle = (object) ['secret' => 'fixture'];
        $cycle->a = $cycle->b = [$cycle, $cycle];

        $masked = (new DataMasker())->mask([$shared, $node, $cycle]);
        self::assertIsArray($masked);
        [$maskedShared, $maskedNode, $maskedCycle] = $masked;

        self::assertEquals((object) ['password' => 'XXX'], $maskedShared);
        for ($i = 0; $i < 40; ++$i) {
            self::assertInstanceOf(\stdClass::class, $maskedNode);
            self::assertSame($maskedNode->left, $maskedNode->right);
            $maskedNode = $maskedNode->left;
        }
        self::assertSame($maskedShared, $maskedNode);

        self::assertInstanceOf(\stdClass::class, $maskedCycle);
        self::assertSame('XXX', $maskedCycle->secret);
        self::assertSame([$maskedCycle, $maskedCycle], $maskedCycle->b);

        // the objects of the caller stay as they are
        self::assertEquals((object) ['password' => 'fixture'], $shared);
    }

    public function testJsonSerializableObjectThatContainsItselfIsMaskedOnce(): void
    {
        $object = new class () implements \JsonSerializable {
            public int $calls = 0;

            /**
             * @return array<string, mixed>
             */
            public function jsonSerialize(): array
            {
                if (++$this->calls > 1000) {
                    throw new \LogicException('jsonSerialize() was called too often');
                }

                return ['name' => 'demo', 'password' => 'fixture', 'left' => $this, 'right' => [$this]];
            }
        };

        $masked = ['name' => 'demo', 'password' => 'XXX', 'left' => 'XXX', 'right' => ['XXX']];
        self::assertSame([$masked, $masked], (new DataMasker())->mask([$object, $object]));
        self::assertSame(1, $object->calls);
    }

    public function testSharedObjectIsNotCutOffAtTheDepthOfAnotherReference(): void
    {
        $shared = (object) ['user' => (object) ['name' => 'demo', 'password' => 'fixture']];
        $deep = $shared;
        for ($i = 0; $i < 61; ++$i) {
            $deep = [$deep];
        }

        $masked = (new DataMasker())->mask(['deep' => $deep, 'shallow' => $shared]);
        self::assertIsArray($masked);
        self::assertEquals((object) ['user' => (object) ['name' => 'demo', 'password' => 'XXX']], $masked['shallow']);
    }
}
