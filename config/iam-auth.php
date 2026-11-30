<?php

return [

    /*
    |--------------------------------------------------------------------------
    | AWS Region
    |--------------------------------------------------------------------------
    |
    | The AWS region used as a fallback when the 'region' key is not set on a
    | specific database connection. Per-connection 'region' takes precedence.
    |
    */

    'region' => env('AWS_DEFAULT_REGION', env('AWS_REGION', 'us-east-1')),

    /*
    |--------------------------------------------------------------------------
    | AWS Credential Provider
    |--------------------------------------------------------------------------
    |
    | The AWS credential provider used for all SDK operations (S3, SQS, SES,
    | RDS token generation, etc.). The default uses the full SDK credential
    | chain. Override to force a specific provider when multiple credential
    | sources exist (e.g. Pod Identity over env vars).
    |
    | Supported: 'default', 'environment', 'ecs', 'web_identity',
    |            'instance_profile', 'sso', 'ini'
    |
    */

    'credential_provider' => env('IAM_AUTH_CREDENTIAL_PROVIDER', 'default'),

    /*
    |--------------------------------------------------------------------------
    | Cache Store
    |--------------------------------------------------------------------------
    |
    | The Laravel cache store for caching RDS IAM auth tokens and resolved
    | AWS SDK credentials when APCu is not available. A single store is used
    | for both (with separate cache keys and TTLs).
    |
    | APCu takes priority when available (best for PHP-FPM), unless 'apcu' is false.
    | Set to null to disable Laravel cache fallback.
    |
    | WARNING: Do not use 'database' or 'dynamodb' -- circular dependency.
    |
    */

    'cache_store' => env('IAM_AUTH_CACHE_STORE'),

    /*
    |--------------------------------------------------------------------------
    | Cache Namespace
    |--------------------------------------------------------------------------
    |
    | Scopes the credential and token cache keys to this application. APCu is
    | shared by every pool under one PHP-FPM master, so applications that
    | share a master MUST NOT share a key. When null, the namespace is
    | derived from the application base path and app name. The credential
    | provider and every AWS_* env var plus HOME are always part of the key,
    | so pools or vhosts that share a code directory but set a different AWS
    | identity get different keys.
    |
    */

    'cache_namespace' => env('IAM_AUTH_CACHE_NAMESPACE'),

    /*
    |--------------------------------------------------------------------------
    | Use APCu
    |--------------------------------------------------------------------------
    |
    | APCu is not an isolation boundary: any code running under the same
    | PHP-FPM master can list and read every APCu entry. If this application
    | shares an FPM master with code you do not trust, disable APCu here and
    | use a 'cache_store' only this application can read, or run the
    | applications under separate FPM masters.
    |
    | Accepts true/false, on/off, yes/no and 1/0. Any other value disables
    | APCu.
    |
    */

    'apcu' => filter_var(env('IAM_AUTH_APCU', true), FILTER_VALIDATE_BOOL),

    /*
    |--------------------------------------------------------------------------
    | RDS Token Cache TTL
    |--------------------------------------------------------------------------
    |
    | How long (in seconds) to cache the RDS IAM auth token. Tokens are
    | valid for 15 minutes. The default of 600 seconds (10 min) leaves a
    | 5-minute buffer before expiry.
    |
    */

    'cache_ttl' => (int) env('IAM_AUTH_CACHE_TTL', 600),

    /*
    |--------------------------------------------------------------------------
    | AWS Credentials Expiry Buffer
    |--------------------------------------------------------------------------
    |
    | How many seconds before the AWS SDK credentials' reported expiration
    | the cache should evict them. Acts as a safety margin against clock
    | drift and serving latency. Smaller values cache credentials longer
    | and hit the credential provider less often; larger values refresh
    | more aggressively at the cost of higher Pod Identity Agent / STS
    | load near session boundaries.
    |
    | The default of 10s is appropriate for NTP-synced infrastructure
    | (typical sub-second drift). Increase if you observe clock drift or
    | use very short-lived sessions.
    |
    */

    'credentials_expiry_buffer' => env('IAM_AUTH_CREDENTIALS_EXPIRY_BUFFER', 10),

    /*
    |--------------------------------------------------------------------------
    | PostgreSQL SSL Mode
    |--------------------------------------------------------------------------
    |
    | The sslmode for PostgreSQL connections with IAM auth. Overrides any
    | 'sslmode' on the database connection to prevent accidental downgrade.
    |
    */

    'pgsql_sslmode' => env('IAM_AUTH_PGSQL_SSLMODE', 'verify-full'),

    /*
    |--------------------------------------------------------------------------
    | SSL CA Certificate Path
    |--------------------------------------------------------------------------
    |
    | Path to the AWS RDS combined CA bundle for SSL verification on all
    | drivers when IAM auth is enabled (MySQL, MariaDB, PostgreSQL).
    |
    | Download: https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem
    |
    */

    'ssl_ca_path' => env('IAM_AUTH_SSL_CA_PATH'),

    /*
    |--------------------------------------------------------------------------
    | Debug Logging
    |--------------------------------------------------------------------------
    |
    | When true, enables verbose debug logging of credential and token cache
    | state for short investigation soaks. High log volume; do not enable
    | in steady-state production. No credential secrets are logged.
    |
    */

    'debug' => (bool) env('IAM_AUTH_DEBUG', false),

];
