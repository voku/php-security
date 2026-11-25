<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use voku\PhpSecurity\Detection\InspectionStatus;
use voku\PhpSecurity\Detection\IntrusionDetector;

final class CorpusTest extends TestCase
{
    /**
     * @param list<string> $expectedRuleIds
     */
    #[DataProvider('provideExpectedFindings')]
    public function testExpectedRulesMatch(string $input, array $expectedRuleIds): void
    {
        $result = IntrusionDetector::defaults()->inspect($input);

        self::assertSame(InspectionStatus::Complete, $result->status());
        self::assertSame([], \array_values(\array_diff($expectedRuleIds, $result->ruleIds())));
    }

    /**
     * @return iterable<string, array{string, list<string>}>
     */
    public static function provideExpectedFindings(): iterable
    {
        foreach (['malicious', 'known-false-positives'] as $file) {
            foreach (self::load($file) as $i => $case) {
                self::assertIsArray($case);
                $input = $case['input'] ?? null;
                $rules = $case['rules'] ?? null;
                self::assertIsString($input);
                self::assertIsArray($rules);

                $ruleIds = [];
                foreach ($rules as $rule) {
                    self::assertIsString($rule);
                    $ruleIds[] = $rule;
                }

                yield "{$file} #{$i}: " . \addcslashes($input, "\0..\37") => [$input, $ruleIds];
            }
        }
    }

    #[DataProvider('provideCleanInput')]
    public function testNoFindings(string $input): void
    {
        $result = IntrusionDetector::defaults()->inspect($input);

        self::assertSame([], $result->ruleIds());
        self::assertTrue($result->isClean());
    }

    /**
     * Known misses are part of it, so that the documented limitations stay true.
     *
     * @return iterable<string, array{string}>
     */
    public static function provideCleanInput(): iterable
    {
        foreach (['benign', 'known-misses'] as $file) {
            foreach (self::load($file) as $i => $case) {
                $input = \is_array($case) ? $case['input'] ?? null : $case;
                self::assertIsString($input);

                yield "{$file} #{$i}: " . $input => [$input];
            }
        }
    }

    /**
     * @return array<array-key, mixed>
     */
    private static function load(string $file): array
    {
        $json = \file_get_contents(__DIR__ . "/../Corpus/{$file}.json");
        self::assertIsString($json);
        $data = \json_decode($json, true, 16, \JSON_THROW_ON_ERROR);
        self::assertIsArray($data);
        self::assertNotSame([], $data);

        return $data;
    }
}
