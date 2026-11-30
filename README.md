# Laravel IAM Auth

AWS IAM authentication for Laravel: RDS database connections and SDK credential caching. Designed for EKS workloads using Pod Identity or IRSA (no sidecars, no static credentials).

## Features

- **RDS IAM Auth** — overrides Laravel's MySQL, MariaDB, and PostgreSQL connectors to generate short-lived IAM auth tokens via the AWS SDK when `use_iam_auth` is enabled on a connection.
- **AWS Credential Caching** — caches resolved AWS SDK credentials across PHP-FPM requests (APCu-first), benefiting all AWS SDK calls (S3, SQS, SES, etc.).

## How It Works

This package overrides Laravel's database connectors for MySQL, MariaDB, and PostgreSQL. When `use_iam_auth` is enabled on a connection, the connector generates a short-lived IAM auth token (via the AWS SDK) and uses it as the database password. The token is generated fresh on each connection; the AWS SDK credential resolution that backs the token signature is cached across PHP-FPM requests (APCu-first).

The package does **not** introduce a new database driver. Laravel's `MySqlConnection`, `MariaDbConnection`, and `PostgresConnection` are used as-is.

The package wires `config('aws.credentials')` to a custom `CachedCredentialProvider` so that the AWS SDK singleton (`app('aws')`) and any client created from it share cached credentials across PHP-FPM requests. Other-package customizations on the SDK singleton are preserved (the singleton is not rebuilt).

## Driver Support

Supports MySQL, MariaDB, and PostgreSQL. All three drivers share the same connector trait (`InjectsIamToken`), so the auth-token signing, cache-defense, and auth-rejection-detection behavior is identical across them.

## Requirements

- PHP >= 8.2
- Laravel 12 or 13
- aws/aws-sdk-php-laravel >= 3.7 and aws/aws-sdk-php >= 3.249 (both installed automatically)
- APCu extension (recommended for production — caches resolved AWS credentials across FPM requests)
- RDS instance with IAM authentication enabled
- SSL CA bundle (bundled — override via `IAM_AUTH_SSL_CA_PATH` env if needed)

## Installation

```bash
composer require hackthebox/laravel-iam-auth
```

The service provider is auto-discovered. To publish the config:

```bash
php artisan vendor:publish --tag=iam-auth-config
```

## Configuration

### Database Connection

Add `use_iam_auth` and `region` to your connection in `config/database.php`:

**MySQL / MariaDB:**

```php
'mysql' => [
    'driver' => 'mysql', // or 'mariadb'
    'host' => env('DB_HOST', '127.0.0.1'),
    'port' => env('DB_PORT', '3306'),
    'database' => env('DB_DATABASE', 'forge'),
    'username' => env('DB_USERNAME', 'forge'),
    'password' => env('DB_PASSWORD', ''),
    'use_iam_auth' => env('DB_USE_IAM_AUTH', false),
    'region' => env('AWS_DEFAULT_REGION', 'eu-central-1'),
    'charset' => 'utf8mb4',
    'collation' => 'utf8mb4_unicode_ci',
    'prefix' => '',
    'strict' => true,
    'engine' => null,
],
```

**PostgreSQL:**

```php
'pgsql' => [
    'driver' => 'pgsql',
    'host' => env('DB_HOST', '127.0.0.1'),
    'port' => env('DB_PORT', '5432'),
    'database' => env('DB_DATABASE', 'forge'),
    'username' => env('DB_USERNAME', 'forge'),
    'password' => env('DB_PASSWORD', ''),
    'use_iam_auth' => env('DB_USE_IAM_AUTH', false),
    'region' => env('AWS_DEFAULT_REGION', 'eu-central-1'),
    'charset' => 'utf8',
    'prefix' => '',
    'schema' => 'public',
],
```

When `use_iam_auth` is `false`, the connector behaves identically to Laravel's default — `password` is used as-is.

### Environment Variables

**Production (EKS with Pod Identity):**

```env
DB_USE_IAM_AUTH=true
DB_PASSWORD=
AWS_DEFAULT_REGION=eu-central-1
```

**Local development:**

```env
DB_USE_IAM_AUTH=false
DB_PASSWORD=secret
```

### Package Config

The package config (`config/iam-auth.php`):

| Key | Default | Description |
|---|---|---|
| `region` | `AWS_DEFAULT_REGION` / `AWS_REGION` env | Fallback region when not set on connection |
| `credential_provider` | `default` | AWS credential provider for all SDK operations (S3, SQS, RDS, etc.). Override with `IAM_AUTH_CREDENTIAL_PROVIDER` env. Supported: `default`, `environment`, `ecs`, `web_identity`, `instance_profile`, `sso`, `ini`. |
| `cache_store` | `null` | Laravel cache store for caching resolved AWS credentials when APCu is unavailable. Use `file`, `redis`, `memcached`, etc. **Never** `database` or `dynamodb`. Override with `IAM_AUTH_CACHE_STORE` env. |
| `cache_namespace` | derived | Scopes the credential cache key to this application. When unset, derived from `base_path()` and `app.name`. The AWS identity (`credential_provider` and every `AWS_*` env var plus `HOME`, including per-pool `env[...]`, `fastcgi_param` and mod_php `SetEnv` values) is always part of the key, so pools or vhosts that share a code directory but set a different AWS identity also get different keys. Override with `IAM_AUTH_CACHE_NAMESPACE` env. |
| `apcu` | `true` | Use APCu when available. Set to `false` when the FPM master is shared with untrusted code (see [Cache security note](#credential-caching)). Accepts `true`/`false`, `on`/`off`, `yes`/`no`, `1`/`0`; any other value disables APCu. Override with `IAM_AUTH_APCU` env. |
| `debug` | `false` | When `true`, emits a verbose `iam-auth.token-access` debug log on every `getToken` call, including `host`, `port`, `username`, `region`, `force_fresh`, and `access_key_prefix` (first 8 characters of the AccessKeyId). High log volume; intended for short investigation soaks only. Override with `IAM_AUTH_DEBUG` env. |
| `pgsql_sslmode` | `verify-full` | SSL mode for PostgreSQL IAM connections. Override with `IAM_AUTH_PGSQL_SSLMODE` env. |
| `ssl_ca_path` | Bundled `global-bundle.pem` | Path to the RDS CA bundle. Override with `IAM_AUTH_SSL_CA_PATH` env. |

## RDS IAM Database User Setup

### MySQL / MariaDB

```sql
CREATE USER 'app_user' IDENTIFIED WITH AWSAuthenticationPlugin AS 'RDS';
GRANT ALL ON mydb.* TO 'app_user'@'%';
```

### PostgreSQL

```sql
CREATE USER app_user WITH LOGIN;
GRANT rds_iam TO app_user;
```

## EKS Pod Identity Setup

1. Install the Pod Identity Agent addon
2. Create an IAM role with a trust policy for `pods.eks.amazonaws.com`
3. Attach an IAM policy allowing `rds-db:connect`
4. Create a pod identity association for your namespace/service account
5. Restart your pods

The AWS SDK default credential chain picks up Pod Identity credentials automatically. No code changes needed beyond enabling `use_iam_auth`.

*The option to force a specific credential provider exists via the `credential_provider` config option.*

## Token Generation

IAM auth tokens are valid for 15 minutes and are generated fresh on each database connection. Because RDS token signing is local HMAC work using already-cached credentials, the cost per connection is negligible.

**Bundled CA certificate:** The package includes the AWS RDS global CA bundle. This certificate bundle may become stale over time. If you encounter SSL verification errors, download the latest bundle from AWS and set `IAM_AUTH_SSL_CA_PATH` to point to it.

## Defensive Behavior

**Expired-on-arrival credentials throw.** When the AWS SDK credential provider hands back a `Credentials` object that is already past its expiration, `CachedCredentialProvider` emits a `Log::warning` under the channel `iam-auth.credentials-expired-on-arrival` and throws a `RuntimeException` before the credentials reach the SigV4 signer. The same guard also lives in `AwsCredentialCacheStore::set()` as defense-in-depth against any external code writing expired credentials directly into the cache.

**Cache-backend resilience.** All three cache operations (`get`, `set`, `remove`) treat Laravel cache backend failures as best-effort: transient errors (e.g. Redis temporarily unavailable) are swallowed and logged under `iam-auth.cache-store-write-failed`, so a single backend blip cannot fail user requests even when credentials were resolved successfully. Misconfiguration (an unsafe `cache_store` like `database` or `dynamodb`) still throws loudly via `assertSafeCacheStore` before any operation.

**Auth rejection triggers a single retry with fresh credentials.** An auth rejection from RDS that reaches the connector triggers the recovery sequence below. How the rejection is recognised depends on the driver:

- **PostgreSQL** — `pdo_pgsql` reports every connect-time failure as SQLSTATE `08006` with driver code `7`, discarding the SQLSTATE the server actually sent (see [Known upstream limitations](#pdo_pgsql-discards-the-servers-sqlstate-when-a-connection-fails)). The driver message is therefore the only usable signal, and it is matched for `PAM authentication failed` (how RDS IAM auth rejects) and `password authentication failed`. Every other `08006` failure — connection refused, unknown database, TLS failure — is not treated as an auth rejection, so no credentials are invalidated and no token is re-signed. Whether Laravel *itself* re-attempts such a connection is decided by its own `LostConnectionDetector` and is unchanged by this package: it matches some of them (`server closed the connection unexpectedly`, several SSL errors) and not others (an unknown database matches nothing, and PostgreSQL 14 reworded the refused-connection message away from the needle the detector still carries). Either way that path costs at most one extra connect and never touches the credential cache.
- **MySQL / MariaDB** — native error code `1045`.
- SQLSTATE class `28` is also accepted. No supported driver currently produces it during connection establishment; it is a forward-compatible guard, not the mechanism protecting PostgreSQL.

The classification is asserted against real servers on every supported engine version by the `driver-shapes` CI job, because fixtures built by hand cannot disagree with a driver.

Recovery sequence:

1. Log `iam-auth.rds-auth-rejected` (warning) with the current credential cache snapshot.
2. Invalidate `CachedCredentialProvider`'s in-process memo and the cross-request store.
3. Re-sign the RDS token against freshly resolved credentials, which also repopulates the store so sibling workers benefit from the rotation.
4. Retry the connection once.

**A persistent misconfiguration pays this cost on every attempt.** PostgreSQL answers a nonexistent role with `password authentication failed` — deliberately, so it does not leak which roles exist — so a typo in `username`, or a role never granted `rds_iam`, is indistinguishable from a genuine IAM rejection. Each attempt then evicts the cross-request credential entry, forcing sibling workers back to the credential provider, and doubles the connect attempts. With an array `host` config, Laravel tries each host in turn and the cost multiplies by the number of hosts. Sustained `iam-auth.rds-auth-rejected-retry-failed` warnings are the signal that something is misconfigured rather than rotating.

If the retry also fails with an auth rejection, `iam-auth.rds-auth-rejected-retry-failed` is logged and the exception is re-thrown. This covers the common case of a credential rotation window landing between the credential cache write and the DB connect.

The credential snapshot in the warning reflects the cache state at the moment the warning fires. On a busy multi-worker pod a concurrent refresh between signing and rejection can produce a snapshot of post-rotation credentials; this is cosmetic and does not affect the retry logic.

**Performance note.** If you disable credential caching (no APCu, no `cache_store`), every DB connection will re-invoke the SDK credential chain. Keep credential caching enabled for IAM-auth workloads.

## Debugging

Set `IAM_AUTH_DEBUG=true` in your environment to enable verbose per-`getToken` logging. The package emits an `iam-auth.token-access` debug line on every call:

- `host`, `port`, `username`, `region`: connection target.
- `force_fresh`: whether the call bypassed the credential cache (i.e., this is a retry after auth rejection).
- `access_key_prefix`: first 8 characters of the AccessKeyId used to sign the token (never the full credential).

The `iam-auth.rds-auth-rejected` and `iam-auth.rds-auth-rejected-retry-failed` warnings are unconditional and fire regardless of `IAM_AUTH_DEBUG`.

This log volume is too high for steady-state production. Enable for short investigation soaks only. No credential secrets are ever logged.

## AWS Credential Caching

When using IAM roles (IRSA, Pod Identity, instance profiles), the AWS SDK resolves credentials via network calls to STS or IMDS on every PHP-FPM request. Under high traffic this adds latency and can hit rate limits.

This package caches resolved AWS SDK credentials across requests, benefiting **all** AWS SDK calls made by your application (S3, SQS, SES, etc.), not just RDS token generation.

The `cache_store` setting controls AWS credential caching. APCu is preferred when available, unless `apcu` is `false`.

**Proactive refresh window.** `CachedCredentialProvider` refreshes credentials 60 seconds before their reported expiration to avoid handing the SigV4 signer credentials that may expire mid-request. The constant (`CachedCredentialProvider::REFRESH_WINDOW = 60`) matches the AWS SDK's own `CredentialProvider::memoize()` default. This window is not configurable in v3; the load impact is bounded (one extra fetch per credentials cycle, where the cycle is hours long for STS sessions).

**Important:** Credential caching only applies to AWS clients created through the SDK singleton (e.g. `app('aws')->createS3()`). Clients instantiated directly (`new S3Client([...])`) bypass the singleton and do not benefit from cached credentials. Always resolve clients via the container:

```php
// Correct: uses cached credentials
$s3 = app('aws')->createS3();

// Bypasses credential caching
$s3 = new \Aws\S3\S3Client([...]);
```

**Cache security note:** Cached AWS credentials are stored in plaintext in the configured backend. Ensure your cache backend is appropriately secured.

APCu shared memory belongs to the PHP-FPM master, not to a pool: every pool and worker under one master reads and writes the same segment. Since v3.1.0 the credential cache key is namespaced per application (`cache_namespace`) and per AWS identity (credential provider, `AWS_*` env vars and `HOME`), so co-hosted applications, and pools of one application with different AWS env, do not share cached credentials. Identity selected only by file contents (for example different `~/.aws/config` files at the same path in chrooted pools) is not part of the key; set `cache_namespace` per pool in that case. Namespacing prevents identity confusion between cooperating applications; it is **not** a confidentiality boundary. Any code under the same master can enumerate APCu keys (`apcu_cache_info()`) and read them. If an FPM master is shared with code you do not trust, run the applications under separate FPM masters (separate containers or `php-fpm` instances), or set `apcu` to `false` and use a `cache_store` only this application can read.

**Laravel 13 `serializable_classes`:** Laravel 13 added a `cache.serializable_classes` config option, defaulted to `false` in fresh installs, which restricts the classes the cache may unserialize (defense against deserialization gadget chains). The `cache_store` fallback path stores an `Aws\Credentials\Credentials` object, so on Laravel 13 apps that keep the `false` default the credential entry is read back as `__PHP_Incomplete_Class` and treated as a cache miss. The effect is silent degradation of the fallback path (every request re-resolves credentials), not an error. If you rely on the `cache_store` fallback rather than APCu, allow-list the class:

```php
// config/cache.php
'serializable_classes' => [
    Aws\Credentials\Credentials::class,
],
```

The APCu path is unaffected (APCu uses its own serialization, not the Laravel cache repository).

**Static credentials are not cached.** Credentials without a reported expiration (e.g. static env keys, `~/.aws/credentials` profiles without an `expiration`) cannot be safely cached because the package has no signal for when to evict them. Each request will re-invoke the SDK credential chain. This is intentional: the expired-on-arrival guard in `AwsCredentialCacheStore::set()` prevents storing credentials the SDK has already marked expired, but long-lived credentials have no expiration to check. Production workloads on IRSA / Pod Identity / instance profiles get full caching benefits because the SDK reports an expiration.

## Known upstream limitations

This package consciously does not work around the following AWS-side gaps. Each limitation is documented so consumers understand the behavior and where to file issues upstream if material.

### EKS Pod Identity Agent may serve credentials AWS has invalidated

The agent's internal cache can lag behind server-side session revocation. No client-side mechanism can detect this. The connector retry helps only if the agent has rotated between attempts. If your observability shows sustained `iam-auth.rds-auth-rejected-retry-failed` events, file with `aws/containers-roadmap`; do not add client-side mitigation here.

### pdo_pgsql discards the server's SQLSTATE when a connection fails

A failed `PQconnectdb` produces no `PGresult`, so libpq cannot supply a SQLSTATE and exposes the failure only as free text via `PQerrorMessage()`. `pdo_pgsql` therefore substitutes a hardcoded `08006` with `PGRES_FATAL_ERROR` (`7`) for every connect-time failure, and the `28P01` the server sent for a rejected password never reaches PHP. Confirmed identical on PostgreSQL 14 through 18, under both `new PDO()` and the `PDO::connect()` path Laravel uses on PHP 8.4+.

The consequence is that PostgreSQL auth rejections can only be distinguished from network failures by matching the driver message, which is what `InjectsIamToken` does. **If you put RDS Proxy in front of the database, re-verify that matching.** The proxy authenticates the client itself rather than delegating to PostgreSQL's PAM module, so its rejection wording is not necessarily either of the two strings matched today, and no proxy runs in CI — the `driver-shapes` job cannot catch a mismatch there. Getting this wrong reproduces exactly the failure this section exists to describe: rejections silently classified as network errors, with the recovery path never running. Two caveats follow from that and are accepted rather than worked around: the match is against English wording, so a server with a non-default `lc_messages` would not be recognised (RDS does not change it), and a future PostgreSQL release that rewords the message would silently return the package to treating the rejection as a network error. The `driver-shapes` CI job exists to catch the second case when a new engine version is added to the matrix.

### AWS SDK retry middleware does not see RDS IAM auth errors

RDS speaks the database wire protocol, so auth rejections arrive as `PDOException`, never as AWS SDK exceptions. The SDK's credential-refresh retry cannot apply. The connector-layer retry in `InjectsIamToken` is the correct place for the equivalent recovery logic.

## Migrating from v2 to v3

If you are on v1, follow the v1 → v2 migration notes in the [v2.x branch README](https://github.com/hackthebox/laravel-iam-auth/blob/main-v2/README.md) first, then return here.

v3 is a breaking change from v2 with the following migration steps:

1. Update `composer.json` to require `^3.0`.
2. Remove `cache_ttl` and `credentials_expiry_buffer` from any `config/iam-auth.php` overrides. The RDS token cache is gone (tokens are signed per call); credential cache expiry is governed by the AWS SDK's standard `Aws\CacheInterface` contract.
3. Remove the `IAM_AUTH_CACHE_TTL` and `IAM_AUTH_CREDENTIALS_EXPIRY_BUFFER` env vars from deployment manifests.
4. Existing APCu/Laravel cache entries from v2 will be discarded automatically (different cache key, different value shape). No migration step required.
5. Custom handlers or middleware on the `aws` SDK singleton now actually survive (v3 no longer rebuilds the singleton).

After deployment, expect occasional `iam-auth.rds-auth-rejected` warnings (followed by silent successful retries) during credential rotation windows. Sustained `iam-auth.rds-auth-rejected-retry-failed` events indicate the residual case and should be escalated upstream.

## License

MIT
