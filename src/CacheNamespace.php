<?php

namespace Hackthebox\IamAuth;

/**
 * Scopes cache keys to the application and to the AWS identity.
 *
 * APCu is shared by every pool and worker under one PHP-FPM master, so a
 * fixed key lets one application read entries cached by another. Keys are
 * therefore suffixed with the application namespace (explicit, or a hash of
 * base path and app name) and a hash of the credential provider and the env
 * vars that select the AWS identity. Pools that share a code directory but
 * set a different identity through per-pool env still get different keys.
 */
final class CacheNamespace
{
    /**
     * Environment variables that select which AWS identity the SDK's
     * credential providers resolve. Read via getenv(), as the SDK does.
     */
    public const IDENTITY_ENV_VARS = [
        'AWS_ACCESS_KEY_ID',
        'AWS_PROFILE',
        'AWS_DEFAULT_PROFILE',
        'AWS_ROLE_ARN',
        'AWS_ROLE_SESSION_NAME',
        'AWS_WEB_IDENTITY_TOKEN_FILE',
        'AWS_CONTAINER_CREDENTIALS_RELATIVE_URI',
        'AWS_CONTAINER_CREDENTIALS_FULL_URI',
        'AWS_CONTAINER_AUTHORIZATION_TOKEN',
        'AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE',
        'AWS_SHARED_CREDENTIALS_FILE',
        'AWS_CONFIG_FILE',
        'HOME',
    ];

    public static function key(string $base): string
    {
        return $base.':'.self::resolve().':'.self::identityFingerprint();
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
        $parts = [(string) config('iam-auth.credential_provider', 'default')];
        foreach (self::IDENTITY_ENV_VARS as $name) {
            $value = getenv($name);
            $parts[] = $name.'='.($value === false ? '' : $value);
        }

        return hash('sha256', implode("\0", $parts));
    }
}
