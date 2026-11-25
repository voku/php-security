<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Detection;

interface Rule
{
    /**
     * Stable identifier, e.g. "SQL-001". Used in exclusions, policies and logs.
     *
     * @return non-empty-string
     */
    public function id(): string;

    public function severity(): Severity;

    public function confidence(): Confidence;

    /**
     * Must be free of side effects. Throwing marks the inspection as failed instead of clean.
     */
    public function matches(string $value): bool;
}
