<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Detection;

enum Confidence: string
{
    /**
     * A pattern looked suspicious. Legitimate input can trigger this.
     */
    case Heuristic = 'heuristic';

    /**
     * The reported property is a fact (e.g. "contains a NUL byte").
     * It still does not prove that an attack took place.
     */
    case Deterministic = 'deterministic';
}
