<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Detection;

use voku\PhpSecurity\Detection\Rule\BidiControlRule;
use voku\PhpSecurity\Detection\Rule\CommandInjectionRule;
use voku\PhpSecurity\Detection\Rule\ControlCharacterRule;
use voku\PhpSecurity\Detection\Rule\InvalidUtf8Rule;
use voku\PhpSecurity\Detection\Rule\NullByteRule;
use voku\PhpSecurity\Detection\Rule\PathTraversalRule;
use voku\PhpSecurity\Detection\Rule\SerializedObjectRule;
use voku\PhpSecurity\Detection\Rule\SqlInjectionRule;
use voku\PhpSecurity\Detection\Rule\SsrfRule;
use voku\PhpSecurity\Detection\Rule\StreamWrapperRule;
use voku\PhpSecurity\Detection\Rule\TemplateInjectionRule;
use voku\PhpSecurity\Detection\Rule\XssRule;
use voku\PhpSecurity\Request\RequestInput;
use voku\PhpSecurity\SecurityLevel;

/**
 * Inspects input without changing, logging or blocking anything.
 */
final readonly class IntrusionDetector
{
    /**
     * Plaintext passwords may look like anything, heuristics on them only punish good passwords.
     *
     * Only at the top level of the body: the client chooses the keys of a list, so "ids[password]" is not a password.
     */
    private const array PASSWORD_FIELDS = ['password', 'password_confirmation', 'current_password', 'new_password', 'passwd', 'pwd'];

    /**
     * @param list<Rule>      $rules
     * @param list<Exclusion> $exclusions
     */
    public function __construct(
        private array $rules,
        private array $exclusions = [],
        private InspectionLimits $limits = new InspectionLimits(),
    ) {
        if ($rules === []) {
            throw new \InvalidArgumentException('A detector without rules would report everything as clean.');
        }
        $ids = [];
        foreach ($rules as $rule) {
            $id = $rule->id();
            if (isset($ids[$id])) {
                throw new \InvalidArgumentException('Rule IDs must be unique.');
            }
            $ids[$id] = true;
        }
    }

    /**
     * All rules. Of the headers, only "User-Agent" and "Referer" are inspected (like up to the Standard level).
     *
     * @param list<Exclusion> $exclusions added to the default exclusion of password fields
     */
    public static function defaults(array $exclusions = [], InspectionLimits $limits = new InspectionLimits()): self
    {
        return self::fromRules(self::defaultRules(), [...$exclusions, ...SecurityLevel::Standard->exclusions()], $limits);
    }

    /**
     * @param list<Exclusion> $exclusions added to the default exclusion of password fields
     */
    public static function forLevel(
        SecurityLevel $level,
        array $exclusions = [],
        InspectionLimits $limits = new InspectionLimits(),
    ): self {
        return self::fromRules($level->rules(), [...$exclusions, ...$level->exclusions()], $limits);
    }

    /**
     * Builds a detector from custom or preset rules while keeping default password-field heuristic exclusions.
     *
     * @param non-empty-list<Rule> $rules
     * @param list<Exclusion>      $exclusions
     */
    public static function fromRules(
        array $rules,
        array $exclusions = [],
        InspectionLimits $limits = new InspectionLimits(),
    ): self {
        $heuristicIds = [];
        foreach ($rules as $rule) {
            if ($rule->confidence() === Confidence::Heuristic) {
                $heuristicIds[] = $rule->id();
            }
        }
        if ($heuristicIds !== []) {
            foreach (self::PASSWORD_FIELDS as $field) {
                $exclusions[] = Exclusion::field($field, $heuristicIds, InputSource::Body);
            }
        }

        return new self($rules, $exclusions, $limits);
    }

    /**
     * @return non-empty-list<Rule>
     */
    public static function defaultRules(): array
    {
        return [
            new NullByteRule(),
            new InvalidUtf8Rule(),
            new ControlCharacterRule(),
            new BidiControlRule(),
            new XssRule(),
            new SqlInjectionRule(),
            new PathTraversalRule(),
            new SerializedObjectRule(),
            new StreamWrapperRule(),
            new CommandInjectionRule(),
            new SsrfRule(),
            new TemplateInjectionRule(),
        ];
    }

    /**
     * @param array<array-key, mixed>|string $input
     */
    public function inspect(array|string $input, InputSource $source = InputSource::Custom): InspectionResult
    {
        return $this->inspectRequest(new RequestInput([[$source, \is_array($input) ? $input : [$input]]]));
    }

    /**
     * The part of a result which this detector would have found itself. The result has to come from a detector with the
     * same limits which finds at least as much: all rules of this one, and not more exclusions.
     *
     * A failed rule has no location: it is kept if this detector has the rule, also if it failed where this detector
     * does not inspect.
     */
    public function partOf(InspectionResult $result): InspectionResult
    {
        $ruleIds = \array_map(static fn (Rule $rule): string => $rule->id(), $this->rules);
        $findings = [];
        foreach ($result->findings as $finding) {
            if (!\in_array($finding->ruleId, $ruleIds, true)) {
                continue;
            }
            foreach ($this->exclusions as $exclusion) {
                if ($exclusion->applies($finding->ruleId, $finding->location)) {
                    continue 2;
                }
            }
            $findings[] = $finding;
        }

        return new InspectionResult($findings, $result->incompleteReasons, \array_values(\array_intersect($result->failedRuleIds, $ruleIds)));
    }

    public function inspectRequest(RequestInput $input): InspectionResult
    {
        $inspection = new Inspection($this->rules, $this->exclusions, $this->limits);
        foreach ($input->parts as [$source, $values]) {
            $inspection->inspectArray($source, $values);
        }
        if ($input->hasUnparsedBody) {
            $inspection->markIncomplete(IncompleteReason::UnparsedBody);
        }

        return $inspection->result();
    }
}
