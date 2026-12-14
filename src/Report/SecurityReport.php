<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Report;

use voku\PhpSecurity\Detection\IncompleteReason;
use voku\PhpSecurity\Detection\InspectionResult;
use voku\PhpSecurity\Policy\Decision;

/**
 * The result of one inspection, the same for every consumer. Never contains inspected values.
 */
final readonly class SecurityReport implements \JsonSerializable
{
    /**
     * Incremented if a field of {@see toArray()} is removed, renamed or changes its meaning.
     */
    public const int SCHEMA_VERSION = 1;

    private const int MAX_FINDINGS = 20;

    /**
     * @param non-empty-string $id              unique per report, e.g. for deduplication or as reference in an error page
     * @param Decision|null    $previewDecision what a stricter setup would have decided, see SecurityProfile::withPreview();
     *                                          the result then contains what that setup found
     */
    public function __construct(
        public string $id,
        public \DateTimeImmutable $time,
        public InspectionResult $result,
        public Decision $decision,
        public ReportContext $context = new ReportContext(),
        public ?Decision $previewDecision = null,
    ) {
    }

    public static function create(
        InspectionResult $result,
        Decision $decision,
        ReportContext $context = new ReportContext(),
        \DateTimeImmutable $time = new \DateTimeImmutable(),
        ?Decision $previewDecision = null,
    ): self {
        return new self(\bin2hex(\random_bytes(16)), $time, $result, $decision, $context, $previewDecision);
    }

    public function isBlocked(): bool
    {
        return $this->decision === Decision::Block;
    }

    /**
     * Stable and bounded representation for logs, queues, SIEM, ...
     *
     * @return array{
     *     schema_version: int,
     *     event: string,
     *     id: string,
     *     time: string,
     *     decision: string,
     *     preview_decision: string|null,
     *     inspection_status: string,
     *     score: int,
     *     rule_ids: list<string>,
     *     findings: list<array{rule_id: string, location: string, severity: string, confidence: string}>,
     *     findings_total: int,
     *     incomplete_reasons: list<string>,
     *     failed_rule_ids: list<string>,
     *     request_id: string|null,
     *     client_ip: string|null,
     *     attributes: array<string, bool|float|int|string|null>
     * }
     */
    public function toArray(): array
    {
        $findings = [];
        foreach (\array_slice($this->result->findings, 0, self::MAX_FINDINGS) as $finding) {
            $findings[] = [
                'rule_id' => $finding->ruleId,
                'location' => $finding->location->toLogString(),
                'severity' => $finding->severity->value,
                'confidence' => $finding->confidence->value,
            ];
        }

        return [
            'schema_version' => self::SCHEMA_VERSION,
            'event' => 'security.inspection',
            'id' => $this->id,
            'time' => $this->time->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d\TH:i:s.v\Z'),
            'decision' => $this->decision->value,
            'preview_decision' => $this->previewDecision?->value,
            'inspection_status' => $this->result->status()->value,
            'score' => $this->result->score(),
            'rule_ids' => $this->result->ruleIds(),
            'findings' => $findings,
            'findings_total' => \count($this->result->findings),
            'incomplete_reasons' => \array_map(static fn (IncompleteReason $reason): string => $reason->value, $this->result->incompleteReasons),
            'failed_rule_ids' => $this->result->failedRuleIds,
            'request_id' => $this->context->requestId,
            'client_ip' => $this->context->clientIp?->value,
            'attributes' => $this->context->attributes,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    #[\Override]
    public function jsonSerialize(): array
    {
        // otherwise an empty map would become a JSON list
        return \array_replace($this->toArray(), ['attributes' => (object) $this->context->attributes]);
    }
}
