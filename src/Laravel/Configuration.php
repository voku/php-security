<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Laravel;

use Illuminate\Http\Request;
use voku\PhpSecurity\Detection\Exclusion;
use voku\PhpSecurity\Detection\InputSource;
use voku\PhpSecurity\Detection\InspectionLimits;
use voku\PhpSecurity\Report\Reporter;
use voku\PhpSecurity\SecurityProfile;
use voku\PhpSecurity\Upload\ClamAvScanner;

/**
 * Reads config/php-security.php. A wrong option is an error and never ignored: a typo could switch off more than you wanted.
 * Only the IDs of the rules are not checked, because an application can have its own.
 *
 * @internal
 */
final readonly class Configuration
{
    private const array OPTIONS = ['level', 'preview', 'log_channel', 'report_client_ip', 'exclusions', 'opaque_bodies', 'limits', 'clamav'];

    private SecurityProfile $profile;

    /** @var list<array{list<string>, Exclusion}> only for some paths */
    private array $pathExclusions;

    /** @var list<string> */
    private array $opaqueBodies;

    public string|false|null $logChannel;

    public bool $reportClientIp;

    public ?ClamAvScanner $scanner;

    /**
     * @throws \InvalidArgumentException
     */
    public function __construct(mixed $options)
    {
        $options = self::map($options, 'php-security', self::OPTIONS);

        // null is a mistake: it must not silently mean that nothing is blocked
        $level = \array_key_exists('level', $options) ? $options['level'] : 'observe';
        $profile = SecurityProfile::level(\is_int($level) ? $level : self::text($level, 'level'))->forLaravel();
        $preview = $options['preview'] ?? null;
        if ($preview !== null && $preview !== '') {
            $profile = $profile->withPreview(\is_int($preview) ? $preview : self::text($preview, 'preview'));
        }

        $limits = self::map($options['limits'] ?? [], 'limits', ['depth', 'values', 'value_bytes', 'total_bytes']);
        $defaults = new InspectionLimits();
        $profile = $profile->withLimits(new InspectionLimits(
            self::number($limits['depth'] ?? $defaults->maxDepth, 'limits.depth'),
            self::number($limits['values'] ?? $defaults->maxValues, 'limits.values'),
            self::number($limits['value_bytes'] ?? $defaults->maxValueBytes, 'limits.value_bytes'),
            self::number($limits['total_bytes'] ?? $defaults->maxTotalBytes, 'limits.total_bytes'),
        ));

        $pathExclusions = [];
        foreach (self::items($options['exclusions'] ?? [], 'exclusions') as $item) {
            $item = self::map($item, 'exclusions', ['field', 'rules', 'source', 'paths']);
            $field = self::field($item['field'] ?? null);
            // null is a mistake here too: it must not silently exclude every rule or every source
            $rules = \array_key_exists('rules', $item) ? self::texts($item['rules'], 'exclusions: rules') : [];
            if ($field === '**' && $rules === [] && !isset($item['source']) && !isset($item['paths'])) {
                // nothing would be inspected anymore
                throw self::invalid('exclusions: field', 'a path, or "**" only together with "rules", "source" or "paths"');
            }
            $exclusion = Exclusion::field(
                $field,
                $rules,
                \array_key_exists('source', $item) ? self::source($item['source']) : null,
            );
            if (\array_key_exists('paths', $item)) {
                $pathExclusions[] = [self::paths($item['paths'], 'exclusions: paths'), $exclusion];
            } else {
                $profile = $profile->withExclusions($exclusion);
            }
        }

        $channel = $options['log_channel'] ?? null;
        $reportClientIp = $options['report_client_ip'] ?? false;
        $clamAv = self::map($options['clamav'] ?? [], 'clamav', ['address', 'timeout']);
        $address = $clamAv['address'] ?? null;

        $this->profile = $profile;
        $this->pathExclusions = $pathExclusions;
        $this->opaqueBodies = self::paths($options['opaque_bodies'] ?? [], 'opaque_bodies');
        $this->logChannel = $channel === null || $channel === '' ? null : ($channel === false ? false : self::text($channel, 'log_channel'));
        $this->reportClientIp = \is_bool($reportClientIp) ? $reportClientIp : throw self::invalid('report_client_ip', 'true or false');
        $this->scanner = $address === null || $address === ''
            ? null
            : new ClamAvScanner(self::text($address, 'clamav.address'), self::number($clamAv['timeout'] ?? 30, 'clamav.timeout'));
    }

    /**
     * @param list<Reporter> $reporters
     */
    public function profile(array $reporters): SecurityProfile
    {
        return $this->profile->withReporters($reporters);
    }

    /**
     * @return list<Exclusion> the ones which are only for the path of this request
     */
    public function exclusionsFor(Request $request): array
    {
        $exclusions = [];
        foreach ($this->pathExclusions as [$paths, $exclusion]) {
            if ($request->is(...$paths)) {
                $exclusions[] = $exclusion;
            }
        }

        return $exclusions;
    }

    public function hasOpaqueBody(Request $request): bool
    {
        return $request->is(...$this->opaqueBodies);
    }

    /**
     * @param list<string> $keys
     *
     * @return array<array-key, mixed>
     */
    private static function map(mixed $value, string $name, array $keys): array
    {
        if (!\is_array($value)) {
            throw self::invalid($name, 'an array');
        }
        $unknown = \array_diff(\array_keys($value), $keys);
        if ($unknown !== []) {
            throw self::invalid($name, \sprintf('one of "%s", not "%s"', \implode('", "', $keys), \implode('", "', $unknown)));
        }

        return $value;
    }

    /**
     * @return list<mixed>
     */
    private static function items(mixed $value, string $name): array
    {
        return \is_array($value) && \array_is_list($value) ? $value : throw self::invalid($name, 'a list');
    }

    /**
     * @return list<non-empty-string>
     */
    private static function texts(mixed $value, string $name): array
    {
        return \array_map(static fn (mixed $item): string => self::text($item, $name), self::items($value, $name));
    }

    /**
     * @return list<non-empty-string>
     */
    private static function paths(mixed $value, string $name): array
    {
        $paths = self::texts($value, $name);
        foreach ($paths as $path) {
            // $request->is() would never match it
            if ($path !== '/' && \str_starts_with($path, '/')) {
                throw self::invalid($name, \sprintf('without a leading slash, not "%s"', $path));
            }
        }

        return $paths;
    }

    /**
     * @return non-empty-string
     */
    private static function field(mixed $value): string
    {
        $path = self::text($value, 'exclusions: field');
        $parts = \explode('.', $path);
        // "article.**.html" would exclude the whole article
        if (\in_array('**', \array_slice($parts, 0, -1), true)) {
            throw self::invalid('exclusions: field', \sprintf('a path with "**" only at the end, not "%s"', $path));
        }
        // "items..html" would exclude nothing
        if (\in_array('', $parts, true)) {
            throw self::invalid('exclusions: field', \sprintf('a path without empty parts, not "%s"', $path));
        }

        return $path;
    }

    /**
     * @return non-empty-string
     */
    private static function text(mixed $value, string $name): string
    {
        return \is_string($value) && $value !== '' ? $value : throw self::invalid($name, 'a text');
    }

    private static function number(mixed $value, string $name): int
    {
        return \is_int($value) && $value > 0 ? $value : throw self::invalid($name, 'a positive number');
    }

    private static function source(mixed $value): InputSource
    {
        return InputSource::tryFrom(self::text($value, 'exclusions: source')) ?? throw self::invalid(
            'exclusions: source',
            'one of ' . \implode(', ', \array_map(static fn (InputSource $source): string => $source->value, InputSource::cases())),
        );
    }

    private static function invalid(string $name, string $expected): \InvalidArgumentException
    {
        return new \InvalidArgumentException(\sprintf('config/php-security.php: "%s" must be %s.', $name, $expected));
    }
}
