<?php

namespace Hackthebox\IamAuth;

/**
 * Scopes cache keys to the application.
 *
 * APCu is shared by every pool and worker under one PHP-FPM master, so a
 * fixed key lets one application read entries cached by another. Keys are
 * therefore suffixed with an explicit namespace when one is configured,
 * otherwise a hash of values that differ between co-hosted applications.
 */
final class CacheNamespace
{
    public static function key(string $base): string
    {
        return $base.':'.self::resolve();
    }

    public static function resolve(): string
    {
        $configured = config('iam-auth.cache_namespace');
        if (is_string($configured) && $configured !== '') {
            return $configured;
        }

        return hash('sha256', implode("\0", [
            base_path(),
            (string) config('app.name'),
            (string) config('iam-auth.credential_provider', 'default'),
        ]));
    }
}
