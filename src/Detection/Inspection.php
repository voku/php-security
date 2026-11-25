<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Detection;

/**
 * Mutable state of exactly one inspection, so detectors stay safe in long-running workers.
 *
 * @internal
 */
final class Inspection
{
    /** @var list<Finding> */
    private array $findings = [];

    /** @var array<string, IncompleteReason> */
    private array $incompleteReasons = [];

    /** @var array<non-empty-string, true> */
    private array $failedRuleIds = [];

    private int $values = 0;

    private int $bytes = 0;

    private bool $exhausted = false;

    /**
     * @param list<Rule>      $rules
     * @param list<Exclusion> $exclusions
     */
    public function __construct(
        private readonly array $rules,
        private readonly array $exclusions,
        private readonly InspectionLimits $limits,
    ) {
    }

    /**
     * @param array<array-key, mixed> $values
     * @param list<int|string>        $path
     */
    public function inspectArray(InputSource $source, array $values, array $path = []): void
    {
        if ($values === []) {
            return;
        }

        if (\count($path) >= $this->limits->maxDepth) {
            $this->markIncomplete(IncompleteReason::MaxDepth);

            return;
        }

        foreach ($values as $key => $value) {
            if ($this->exhausted) {
                return;
            }

            $childPath = [...$path, $key];

            if (\is_string($key)) {
                $this->inspectString(new InputLocation($source, $childPath, isKey: true), $key);
            }

            if (\is_array($value)) {
                $this->countValue();
                $this->inspectArray($source, $value, $childPath);
            } elseif ($value instanceof \stdClass) {
                // e.g. json_decode() without assoc
                $this->countValue();
                $this->inspectArray($source, \get_object_vars($value), $childPath);
            } elseif (\is_string($value)) {
                $this->countValue();
                $this->inspectString(new InputLocation($source, $childPath), $value);
            } elseif ($value === null || \is_scalar($value)) {
                $this->countValue();
            } else {
                $this->markIncomplete(IncompleteReason::UnsupportedType);
            }
        }
    }

    public function markIncomplete(IncompleteReason $reason): void
    {
        $this->incompleteReasons[$reason->value] = $reason;
    }

    public function result(): InspectionResult
    {
        return new InspectionResult(
            $this->findings,
            \array_values($this->incompleteReasons),
            \array_keys($this->failedRuleIds),
        );
    }

    private function countValue(): void
    {
        ++$this->values;
        if ($this->values > $this->limits->maxValues) {
            $this->exhausted = true;
            $this->markIncomplete(IncompleteReason::MaxValues);
        }
    }

    private function inspectString(InputLocation $location, string $value): void
    {
        if ($this->exhausted || $value === '') {
            return;
        }

        if (\strlen($value) > $this->limits->maxValueBytes) {
            $this->markIncomplete(IncompleteReason::MaxValueBytes);
            $value = self::cut($value, $this->limits->maxValueBytes);
        }

        $remaining = $this->limits->maxTotalBytes - $this->bytes;
        if (\strlen($value) > $remaining) {
            $this->exhausted = true;
            $this->markIncomplete(IncompleteReason::MaxTotalBytes);
            $value = self::cut($value, $remaining);
        }
        $this->bytes += \strlen($value);

        foreach ($this->rules as $rule) {
            if ($this->isExcluded($rule->id(), $location)) {
                continue;
            }

            try {
                $matched = $rule->matches($value);
            } catch (\Throwable) {
                // not swallowed: the result status becomes "failed"
                $this->failedRuleIds[$rule->id()] = true;

                continue;
            }

            if ($matched) {
                $this->findings[] = new Finding($rule->id(), $location, $rule->severity(), $rule->confidence());
            }
        }
    }

    private function isExcluded(string $ruleId, InputLocation $location): bool
    {
        foreach ($this->exclusions as $exclusion) {
            if ($exclusion->applies($ruleId, $location)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Cuts without splitting a UTF-8 sequence, a half character would look like invalid input.
     */
    private static function cut(string $value, int $bytes): string
    {
        for ($i = 0; $i < 3 && $bytes > 0 && (\ord($value[$bytes]) & 0xC0) === 0x80; ++$i) {
            --$bytes;
        }

        return \substr($value, 0, $bytes);
    }
}
