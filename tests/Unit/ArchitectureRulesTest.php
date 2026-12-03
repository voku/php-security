<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Tests\Unit;

use ItpContext\Service\ApplicableRuleResolver;
use ItpContext\Service\Validator;
use PHPUnit\Framework\TestCase;
use voku\PhpSecurity\Architecture\ArchitectureRules;

final class ArchitectureRulesTest extends TestCase
{
    public function testRuleDefinitionsAreValid(): void
    {
        self::assertSame([], (new Validator())->validateEnumClass(ArchitectureRules::class));
    }

    public function testEveryProofAndAdrExists(): void
    {
        foreach (ArchitectureRules::cases() as $rule) {
            $definition = $rule->getDefinition();
            foreach ($definition->verifiedBy as $proof) {
                self::assertTrue(\class_exists($proof), $rule->name . ' cites a missing test: ' . $proof);
            }
            foreach ($definition->refs as $ref) {
                self::assertFileExists(\dirname(__DIR__, 2) . '/' . $ref, $rule->name);
            }
        }
    }

    public function testOnlyTheCentralClassesCarryRules(): void
    {
        $files = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator(\dirname(__DIR__, 2) . '/src', \FilesystemIterator::SKIP_DOTS));
        $paths = [];
        foreach ($files as $file) {
            if ($file instanceof \SplFileInfo && $file->getExtension() === 'php') {
                $paths[] = $file->getPathname();
            }
        }

        $subjects = [];
        foreach ((new ApplicableRuleResolver())->resolveFiles($paths) as $rule) {
            foreach ($rule->subjects as $subject) {
                $subjects[] = $subject;
            }
        }
        \sort($subjects);

        self::assertSame([
            'voku\PhpSecurity\Detection\Pattern',
            'voku\PhpSecurity\Http\SecurityHeaders',
            'voku\PhpSecurity\Http\SecurityMiddleware',
            'voku\PhpSecurity\Network\ClientIpResolver',
            'voku\PhpSecurity\Report\EventDispatcherReporter',
            'voku\PhpSecurity\Sanitization\XssSanitizer',
            'voku\PhpSecurity\SecurityProfile',
        ], $subjects);
    }
}
