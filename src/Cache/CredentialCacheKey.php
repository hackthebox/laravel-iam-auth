<?php

namespace Hackthebox\IamAuth\Cache;

/**
 * Derives the cache key under which resolved AWS credentials are stored.
 *
 * APCu is shared by every pool and worker under one PHP-FPM master, so a
 * fixed key lets one application read credentials cached by another. The
 * key is therefore scoped twice: to the application (an explicit namespace,
 * or a hash of base path and app name) and to the AWS identity the SDK will
 * resolve (a hash of the credential provider, every AWS_* env var and HOME,
 * read via getenv() as the SDK does). Pools that share a code directory but
 * set a different identity through per-pool env still get different keys.
 */
final class CredentialCacheKey
{
    public static function resolve(): string
    {
        return AwsCredentialCacheStore::CACHE_KEY.':'.self::namespace().':'.self::identityFingerprint();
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
        ]));
    }

    public static function identityFingerprint(): string
    {
        // The no-argument form of getenv omits FastCGI params; per-name lookups, like the SDK's, include them.
        $names = array_filter(
            array_unique(array_merge(array_keys(getenv()), array_keys($_SERVER), array_keys($_ENV))),
            static fn ($name) => is_string($name) && (str_starts_with($name, 'AWS_') || $name === 'HOME'),
        );
        sort($names);

        $env = [];
        foreach ($names as $name) {
            $env[$name] = (string) getenv($name);
        }

        return hash('sha256', (string) config('iam-auth.credential_provider', 'default')."\0".http_build_query($env));
    }
}
