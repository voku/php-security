<?php

declare(strict_types=1);

namespace voku\PhpSecurity\Detection;

use voku\PhpSecurity\Detection\Rule\BidiControlRule;
use voku\PhpSecurity\Detection\Rule\TemplateInjectionRule;
use voku\PhpSecurity\Detection\Rule\XssRule;

/**
 * Curated exclusion presets for popular PHP ecosystems so applications remain protected
 * without breaking rich-text editors, CSRF tokens, or framework redirects out of the box.
 */
final class FrameworkExclusions
{
    /**
     * WordPress preset: protects against SQLi, RCE, SSRF, traversal, and NUL bytes while
     * allowing Gutenberg/classic editor HTML and admin redirect URLs.
     *
     * @return list<Exclusion>
     */
    public static function wordpress(): array
    {
        return [
            Exclusion::field('content', [XssRule::ID, TemplateInjectionRule::ID], InputSource::Body),
            Exclusion::field('post_content', [XssRule::ID, TemplateInjectionRule::ID], InputSource::Body),
            Exclusion::field('post_excerpt', [XssRule::ID, TemplateInjectionRule::ID], InputSource::Body),
            Exclusion::field('excerpt', [XssRule::ID, TemplateInjectionRule::ID], InputSource::Body),
            Exclusion::field('customize_changeset_data', [XssRule::ID, TemplateInjectionRule::ID], InputSource::Body),
            Exclusion::field('_wp_http_referer', [XssRule::ID], InputSource::Body),
            Exclusion::field('_wp_http_referer', [XssRule::ID], InputSource::Query),
            Exclusion::field('redirect_to', [XssRule::ID], InputSource::Body),
            Exclusion::field('redirect_to', [XssRule::ID], InputSource::Query),
        ];
    }

    /**
     * Laravel preset: protects request inputs while excluding framework CSRF tokens and encrypted cookies.
     *
     * @return list<Exclusion>
     */
    public static function laravel(): array
    {
        return [
            Exclusion::field('_token', [XssRule::ID, BidiControlRule::ID], InputSource::Body),
            Exclusion::field('_previous', [XssRule::ID], InputSource::Body),
            Exclusion::field('XSRF-TOKEN', [XssRule::ID, BidiControlRule::ID], InputSource::Cookie),
            Exclusion::field('laravel_session', [XssRule::ID, BidiControlRule::ID], InputSource::Cookie),
        ];
    }

    /**
     * Generic CMS / editor preset for rich HTML or Markdown fields.
     *
     * @return list<Exclusion>
     */
    public static function cms(): array
    {
        return [
            Exclusion::field('html', [XssRule::ID, TemplateInjectionRule::ID], InputSource::Body),
            Exclusion::field('body', [XssRule::ID, TemplateInjectionRule::ID], InputSource::Body),
            Exclusion::field('markdown', [XssRule::ID, TemplateInjectionRule::ID], InputSource::Body),
            Exclusion::field('article', [XssRule::ID, TemplateInjectionRule::ID], InputSource::Body),
            Exclusion::field('description', [XssRule::ID, TemplateInjectionRule::ID], InputSource::Body),
        ];
    }

    /**
     * @return list<Exclusion>
     */
    public static function forFramework(string $framework): array
    {
        return match (\strtolower(\trim($framework))) {
            'wordpress', 'wp' => self::wordpress(),
            'laravel' => self::laravel(),
            'cms' => self::cms(),
            'generic', 'default', '' => [],
            default => throw new \InvalidArgumentException(\sprintf('Unknown framework preset "%s".', $framework)),
        };
    }
}
