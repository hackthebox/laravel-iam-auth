<?php

namespace Hackthebox\IamAuth\Cache;

/**
 * Derives the cache key under which resolved AWS credentials are stored.
 *
 * APCu is shared by every pool and worker under one PHP-FPM master, so a
 * fixed key lets one application read credentials cached by another. The
 * key is therefore scoped to the application: an explicit namespace when one
 * is configured, otherwise a hash of values that differ between co-hosted
 * applications.
 */
final class CredentialCacheKey
{
    public static function resolve(): string
    {
        return AwsCredentialCacheStore::CACHE_KEY.':'.self::namespace();
    }

    public static function namespace(): string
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
