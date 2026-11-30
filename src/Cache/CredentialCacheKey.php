<?php

namespace Hackthebox\IamAuth\Cache;

/**
 * Derives the cache key under which resolved AWS credentials are stored.
 *
 * APCu is shared by every pool and worker under one PHP-FPM master, so a
 * fixed key lets one application read credentials cached by another. The
 * key is therefore scoped twice: to the application (an explicit namespace,
 * or a hash of base path and app name) and to the AWS identity the SDK will
 * resolve (the credential provider, every AWS_* env var and HOME). Pools or
 * vhosts that share a code directory but set a different identity through env
 * still get different keys. Both are folded into one 32-hex suffix so the key
 * stays within Memcached's 250-byte limit and contains no whitespace.
 */
final class CredentialCacheKey
{
    public static function resolve(): string
    {
        return AwsCredentialCacheStore::CACHE_KEY.':'.substr(hash('sha256', self::namespace()."\0".self::identityFingerprint()), 0, 32);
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
        // Under mod_php, getenv() without arguments omits Apache SetEnv values, which
        // getenv($name) (the SDK's call) and $_SERVER include. Under PHP-FPM it already
        // includes FastCGI params.
        $names = array_filter(
            array_unique([...array_keys(getenv()), ...array_keys($_SERVER), ...array_keys($_ENV)]),
            static fn ($name) => is_string($name) && (str_starts_with($name, 'AWS_') || $name === 'HOME'),
        );

        $env = [];
        foreach ($names as $name) {
            $value = getenv($name);
            $env[$name] = $value !== false ? $value : (string) ($_SERVER[$name] ?? $_ENV[$name] ?? '');
        }
        ksort($env);

        return hash('sha256', (string) config('iam-auth.credential_provider', 'default')."\0".http_build_query($env));
    }
}
