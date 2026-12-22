<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use voku\PhpSecurity\Detection\Confidence;
use voku\PhpSecurity\Detection\Exclusion;
use voku\PhpSecurity\Detection\IncompleteReason;
use voku\PhpSecurity\Detection\InputLocation;
use voku\PhpSecurity\Detection\InputSource;
use voku\PhpSecurity\Detection\InspectionLimits;
use voku\PhpSecurity\Detection\InspectionStatus;
use voku\PhpSecurity\Detection\IntrusionDetector;
use voku\PhpSecurity\Detection\Pattern;
use voku\PhpSecurity\Detection\PatternFailed;
use voku\PhpSecurity\Detection\Rule;
use voku\PhpSecurity\Detection\Rule\InvalidUtf8Rule;
use voku\PhpSecurity\Detection\Rule\NullByteRule;
use voku\PhpSecurity\Detection\Severity;

final class IntrusionDetectorTest extends TestCase
{
    public function testFindsNestedValuesAndReportsTheLocation(): void
    {
        $result = IntrusionDetector::defaults()->inspect(['items' => [['name' => "a\0b"]]], InputSource::Body);

        self::assertCount(1, $result->findings);
        self::assertSame('INPUT-001', $result->findings[0]->ruleId);
        self::assertSame(Confidence::Deterministic, $result->findings[0]->confidence);
        self::assertSame(['items', 0, 'name'], $result->findings[0]->location->path);
        self::assertSame('body.items.0.name', $result->findings[0]->location->toLogString());
    }

    public function testInspectsKeysOnEveryLevel(): void
    {
        $result = IntrusionDetector::defaults()->inspect(['a' => ["' or '1'='1" => 'x']]);

        self::assertSame(['SQL-001'], $result->ruleIds());
        self::assertTrue($result->findings[0]->location->isKey);
        self::assertSame('custom.a.[key]', $result->findings[0]->location->toLogString());
    }

    public function testInspectsDecodedJsonObjects(): void
    {
        $result = IntrusionDetector::defaults()->inspect(['json' => (object) ['x' => "\0"]]);

        self::assertTrue($result->hasRule('INPUT-001'));
    }

    public function testDoesNotModifyTheInput(): void
    {
        $input = ['x' => '<script>alert(1)</script>', 'y' => ["\0"]];
        $copy = \unserialize(\serialize($input));

        IntrusionDetector::defaults()->inspect($input);

        self::assertSame($copy, $input);
    }

    public function testStateDoesNotLeakIntoTheNextInspection(): void
    {
        $detector = IntrusionDetector::defaults();

        self::assertFalse($detector->inspect('<script>alert(1)</script>')->isClean());
        self::assertTrue($detector->inspect('Hello')->isClean());
        self::assertTrue($detector->inspect('<b>Hello</b>')->isClean());
    }

    public function testScoreCountsEveryRuleOnce(): void
    {
        $result = IntrusionDetector::defaults()->inspect(['a' => '1 or 1=1', 'b' => '2 or 2=2', 'c' => "\0"]);

        self::assertCount(3, $result->findings);
        self::assertSame(Severity::High->weight() + Severity::Critical->weight(), $result->score());
    }

    public function testInvalidUtf8DoesNotDisableOtherRules(): void
    {
        $result = IntrusionDetector::defaults()->inspect("\xFF' or '1'='1");

        self::assertSame(['INPUT-002', 'SQL-001'], $result->ruleIds());
    }

    public function testPasswordsAreOnlyCheckedForDeterministicProblems(): void
    {
        $detector = IntrusionDetector::defaults();

        self::assertTrue($detector->inspect(['password' => "' or 1=1 <script>"], InputSource::Body)->isClean());
        self::assertSame(['INPUT-001'], $detector->inspect(['password' => "x\0"], InputSource::Body)->ruleIds());
        self::assertFalse($detector->inspect(['password' => "' or 1=1"], InputSource::Query)->isClean());
        self::assertFalse($detector->inspect(['password' => ['x' => "' or 1=1"]], InputSource::Body)->isClean());
    }

    public function testPasswordExclusionsOnlyApplyToTheTopLevelOfTheBody(): void
    {
        $detector = IntrusionDetector::defaults();
        $payload = "' or 1=1";

        foreach (['password', 'password_confirmation', 'current_password', 'new_password', 'passwd', 'pwd'] as $name) {
            self::assertTrue($detector->inspect([$name => $payload], InputSource::Body)->isClean(), $name);
            self::assertTrue($detector->inspect([$name => "x\0"], InputSource::Body)->hasRule('INPUT-001'), $name);
            self::assertTrue($detector->inspect([$name => $payload], InputSource::Query)->hasRule('SQL-001'), $name);

            // the client chooses the keys of a list ("ids[]")
            self::assertTrue($detector->inspect(['ids' => [$name => $payload]], InputSource::Body)->hasRule('SQL-001'), $name);
            self::assertTrue($detector->inspect(['users' => [(object) [$name => $payload]]], InputSource::Body)->hasRule('SQL-001'), $name);
        }

        // the password of a known form
        $withForm = IntrusionDetector::defaults([Exclusion::field('user.password', ['SQL-001'], InputSource::Body)]);
        self::assertTrue($withForm->inspect(['user' => ['password' => $payload]], InputSource::Body)->isClean());
        self::assertTrue($withForm->inspect(['ids' => ['password' => $payload]], InputSource::Body)->hasRule('SQL-001'));

        self::assertTrue($detector->inspect(['password' => [$payload => 'safe']], InputSource::Body)->hasRule('SQL-001'));
        self::assertTrue($detector->inspect(['user.password' => $payload], InputSource::Body)->hasRule('SQL-001'));
        self::assertTrue($detector->inspect(['Password' => $payload], InputSource::Body)->hasRule('SQL-001'));
    }

    public function testExclusions(): void
    {
        $payload = '1 or 1=1';
        $detector = IntrusionDetector::defaults([
            Exclusion::field('search', ['SQL-001']),
            Exclusion::field('items.*.sql', ['SQL-001'], InputSource::Body),
            Exclusion::field('raw.**'),
        ]);

        self::assertTrue($detector->inspect(['search' => $payload])->isClean());
        self::assertTrue($detector->inspect(['items' => [['sql' => $payload]]], InputSource::Body)->isClean());
        self::assertTrue($detector->inspect(['raw' => ['a' => ['b' => $payload]]])->isClean());

        self::assertFalse($detector->inspect(['search' => "\0"])->isClean());
        self::assertFalse($detector->inspect(['search' => [$payload]])->isClean());
        self::assertFalse($detector->inspect(['other' => $payload])->isClean());
        self::assertFalse($detector->inspect(['items' => [['sql' => $payload]]], InputSource::Query)->isClean());
        self::assertFalse($detector->inspect(['items.0.sql' => $payload], InputSource::Body)->isClean());
        self::assertFalse($detector->inspect(['raw' => ['1 or 1=1' => 'key']])->isClean());
    }

    public function testRulesCanBeDisabledGlobally(): void
    {
        $detector = IntrusionDetector::defaults([Exclusion::rules(['SQL-001'])]);

        self::assertTrue($detector->inspect(['1 or 1=1' => '1 or 1=1'])->isClean());
    }

    /**
     * @param array<array-key, mixed> $input
     */
    #[DataProvider('provideIncomplete')]
    public function testNotInspectedInputIsNeverClean(InspectionLimits $limits, array $input, IncompleteReason $reason): void
    {
        $result = (new IntrusionDetector([new NullByteRule()], [], $limits))->inspect($input);

        self::assertSame([], $result->findings);
        self::assertSame(InspectionStatus::Incomplete, $result->status());
        self::assertSame([$reason], $result->incompleteReasons);
        self::assertFalse($result->isClean());
    }

    /**
     * @return iterable<string, array{InspectionLimits, array<array-key, mixed>, IncompleteReason}>
     */
    public static function provideIncomplete(): iterable
    {
        yield 'depth' => [new InspectionLimits(maxDepth: 2), [[["\0"]]], IncompleteReason::MaxDepth];
        yield 'values' => [new InspectionLimits(maxValues: 2), ['a', 'b', "\0"], IncompleteReason::MaxValues];
        yield 'scalars count as well' => [new InspectionLimits(maxValues: 2), [1, true, "\0"], IncompleteReason::MaxValues];
        yield 'nested arrays count as well' => [new InspectionLimits(maxValues: 2), [[], [], "\0"], IncompleteReason::MaxValues];
        yield 'value bytes' => [new InspectionLimits(maxValueBytes: 4), ["aaaa\0"], IncompleteReason::MaxValueBytes];
        yield 'total bytes' => [new InspectionLimits(maxTotalBytes: 4), ['aaa', "bb\0", 'ccc'], IncompleteReason::MaxTotalBytes];
        yield 'unsupported type' => [new InspectionLimits(), [new \ArrayObject(["\0"])], IncompleteReason::UnsupportedType];
    }

    public function testExactLimitsAreComplete(): void
    {
        $limits = new InspectionLimits(maxDepth: 2, maxValues: 2, maxValueBytes: 4, maxTotalBytes: 4);

        self::assertTrue((new IntrusionDetector([new NullByteRule()], [], $limits))->inspect([['aaaa']])->isClean());
    }

    public function testLimitsDoNotSplitCharacters(): void
    {
        $limits = new InspectionLimits(maxValueBytes: 5);

        foreach (['aaaaä', 'aaa€', 'aa😀', 'aaaa😀', '日本'] as $value) {
            $result = (new IntrusionDetector([new InvalidUtf8Rule()], [], $limits))->inspect($value);
            self::assertSame([], $result->findings, $value);
            self::assertSame(InspectionStatus::Incomplete, $result->status(), $value);
        }
    }

    public function testMatchesInsideOfTheInspectedPrefixAreReported(): void
    {
        $result = (new IntrusionDetector([new NullByteRule()], [], new InspectionLimits(maxValueBytes: 4)))->inspect("a\0aaaaaaa");

        self::assertTrue($result->hasRule('INPUT-001'));
        self::assertSame(InspectionStatus::Incomplete, $result->status());
    }

    public function testFailingRuleIsNotClean(): void
    {
        $rule = new class implements Rule {
            public function id(): string
            {
                return 'TEST-001';
            }

            public function severity(): Severity
            {
                return Severity::Low;
            }

            public function confidence(): Confidence
            {
                return Confidence::Heuristic;
            }

            public function matches(string $value): bool
            {
                throw new \RuntimeException('secret ' . $value);
            }
        };

        $result = (new IntrusionDetector([$rule, new NullByteRule()]))->inspect("\0");

        self::assertSame(InspectionStatus::Failed, $result->status());
        self::assertSame(['TEST-001'], $result->failedRuleIds);
        self::assertTrue($result->hasRule('INPUT-001'));
    }

    public function testPcreErrorsAreFailures(): void
    {
        $old = \ini_set('pcre.backtrack_limit', '1');
        $oldJit = \ini_set('pcre.jit', '0');

        try {
            $result = (new IntrusionDetector([new Rule\SqlInjectionRule()]))->inspect(\str_repeat("' or ", 50));
        } finally {
            \ini_set('pcre.backtrack_limit', (string) $old);
            \ini_set('pcre.jit', (string) $oldJit);
        }

        self::assertSame(InspectionStatus::Failed, $result->status());
    }

    #[DataProvider('provideExpensiveInput')]
    public function testRuntimeIsBounded(string $seed): void
    {
        $value = \substr(\str_repeat($seed, 32_768), 0, 32_768);
        $start = \hrtime(true);

        IntrusionDetector::defaults()->inspect($value);

        // generous for CI and Xdebug, quadratic behaviour would need much longer
        self::assertLessThan(5.0, (\hrtime(true) - $start) / 1e9);
    }

    /**
     * @return iterable<array{string}>
     */
    public static function provideExpensiveInput(): iterable
    {
        foreach (['<', '/*', '/*!', "' or (", "')", '../', '..%2f', '&#x3c;', '<script>', '<img onerror=', 'union select a ', ' ', 'O:1:"', 'a/', '%25', "'-"] as $seed) {
            yield $seed => [$seed];
        }
    }

    public function testEmptyRuleListIsRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        new IntrusionDetector([]);
    }

    public function testRuleIdsAreUnique(): void
    {
        $ids = \array_map(static fn (Rule $rule): string => $rule->id(), IntrusionDetector::defaultRules());

        self::assertSame($ids, \array_values(\array_unique($ids)));
    }

    #[DataProvider('provideInvalidInspectionLimits')]
    public function testInspectionLimitsValidation(int $maxDepth, int $maxValues, int $maxValueBytes, int $maxTotalBytes): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Inspection limits must be positive.');

        new InspectionLimits($maxDepth, $maxValues, $maxValueBytes, $maxTotalBytes);
    }

    /**
     * @return iterable<string, array{int, int, int, int}>
     */
    public static function provideInvalidInspectionLimits(): iterable
    {
        yield 'invalid maxDepth zero' => [0, 100, 100, 100];
        yield 'invalid maxDepth negative' => [-1, 100, 100, 100];
        yield 'invalid maxValues zero' => [10, 0, 100, 100];
        yield 'invalid maxValues negative' => [10, -5, 100, 100];
        yield 'invalid maxValueBytes zero' => [10, 100, 0, 100];
        yield 'invalid maxValueBytes negative' => [10, 100, -1, 100];
        yield 'invalid maxTotalBytes zero' => [10, 100, 100, 0];
        yield 'invalid maxTotalBytes negative' => [10, 100, 100, -10];
    }

    public function testExclusionEmptyFieldThrows(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('The field path must not be empty.');

        Exclusion::field('');
    }

    public function testExclusionEmptyRulesThrows(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('At least one rule ID is needed.');

        Exclusion::rules([]);
    }

    public function testExclusionDetailedMatching(): void
    {
        $fieldExclusion = Exclusion::field('user.bio', ['SQL-001'], InputSource::Body);

        $bodyLocation = new InputLocation(InputSource::Body, ['user', 'bio']);
        $queryLocation = new InputLocation(InputSource::Query, ['user', 'bio']);
        $keyLocation = new InputLocation(InputSource::Body, ['user', 'bio'], isKey: true);
        $otherFieldLocation = new InputLocation(InputSource::Body, ['user', 'name']);
        $shorterLocation = new InputLocation(InputSource::Body, ['user']);

        // Matches when source, path, and rule match, and isKey is false
        self::assertTrue($fieldExclusion->applies('SQL-001', $bodyLocation));

        // Does not match other rules
        self::assertFalse($fieldExclusion->applies('XSS-001', $bodyLocation));

        // Does not match different source
        self::assertFalse($fieldExclusion->applies('SQL-001', $queryLocation));

        // Field exclusion never applies to keys
        self::assertFalse($fieldExclusion->applies('SQL-001', $keyLocation));

        // Path mismatch
        self::assertFalse($fieldExclusion->applies('SQL-001', $otherFieldLocation));
        self::assertFalse($fieldExclusion->applies('SQL-001', $shorterLocation));

        // Rules exclusion applies to keys as well
        $rulesExclusion = Exclusion::rules(['SQL-001'], InputSource::Body);
        self::assertTrue($rulesExclusion->applies('SQL-001', $keyLocation));
        self::assertFalse($rulesExclusion->applies('SQL-001', $queryLocation));
        self::assertFalse($rulesExclusion->applies('XSS-001', $keyLocation));
    }

    public function testInputLocationFormatting(): void
    {
        $loc1 = new InputLocation(InputSource::Query, ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'extra1', 'extra2']);
        self::assertSame('query.a.b.c.d.e.f.g.h.[...]', $loc1->toLogString());

        $loc2 = new InputLocation(InputSource::Body, ['dangerous<key>"with\'chars', 'normal']);
        self::assertSame('body.[name].[name]', $loc2->toLogString());
        self::assertSame('body.form.[name].[key]', (new InputLocation(InputSource::Body, ['form', 'a b', 'c'], isKey: true))->toLogString());
        self::assertSame("body.[name]", (new InputLocation(InputSource::Body, ["name\n"]))->toLogString());

        $longSegment = \str_repeat('a', 60);
        $loc3 = new InputLocation(InputSource::Header, [$longSegment]);
        self::assertSame('header.' . \str_repeat('a', 40), $loc3->toLogString());

        $locKey = new InputLocation(InputSource::Cookie, ['session_id'], isKey: true);
        self::assertSame('cookie.[key]', $locKey->toLogString());

        $locEmptyKey = new InputLocation(InputSource::Path, [], isKey: true);
        self::assertSame('path', $locEmptyKey->toLogString());
    }

    public function testPatternHelper(): void
    {
        self::assertSame('a_b_c_', Pattern::replace('/[0-9]/', '_', 'a1b2c3'));
        self::assertTrue(Pattern::isValidUtf8('Valid UTF-8 string äöü €'));
        self::assertFalse(Pattern::isValidUtf8("\xC0\xAF"));

        $this->expectException(PatternFailed::class);
        $this->expectExceptionMessage('Pattern could not be evaluated:');
        Pattern::matches('/(?/', 'test');
    }

    public function testPatternReplaceFailure(): void
    {
        $this->expectException(PatternFailed::class);
        $this->expectExceptionMessage('Pattern could not be evaluated:');
        Pattern::replace('/(?/', 'x', 'test');
    }
}
