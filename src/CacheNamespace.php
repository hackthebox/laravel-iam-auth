<?php

namespace Hackthebox\IamAuth;

/**
 * Scopes cache keys to the application and to the AWS identity.
 *
 * APCu is shared by every pool and worker under one PHP-FPM master, so a
 * fixed key lets one application read entries cached by another. Keys are
 * therefore suffixed with one hash of the application namespace (explicit, or
 * a hash of base path and app name) and the AWS identity: the credential
 * provider, every AWS_* env var and HOME. Pools or vhosts that share a code
 * directory but set a different identity through env still get different
 * keys. Any further key parts (such as an RDS host) go into the same hash, so
 * every key is the base plus a fixed 32 hex characters: short enough to stay
 * within Memcached's 250-byte limit after a Laravel cache prefix, and free of
 * whitespace.
 */
final class CacheNamespace
{
    public static function key(string $base, string ...$parts): string
    {
        return $base.':'.substr(hash('sha256', implode("\0", [self::resolve(), self::identityFingerprint(), ...$parts])), 0, 32);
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
