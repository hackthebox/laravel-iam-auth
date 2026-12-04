# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.1.0] - 2026-12-04

### Security

- Credential and RDS token cache keys are now namespaced per application. Previously every application stored resolved AWS credentials under the fixed key `iam_auth:aws_credentials`. APCu is shared by all pools under one PHP-FPM master, so two applications using this package under the same master resolved whichever application's credentials were cached first, and used that AWS identity for every SDK call. Keys are now `<prefix>:<hash>` on both the APCu and `cache_store` paths, where `<hash>` is 32 hex characters of a SHA-256 over the namespace and the AWS identity. The identity is `credential_provider` and every `AWS_*` env var plus `HOME`, including values set per FPM pool (`env[...]`), per nginx vhost (`fastcgi_param`) and per Apache vhost under mod_php (`SetEnv`), so pools or vhosts that serve the same code directory with different AWS env also get different keys. The fixed-length suffix keeps keys within Memcached's 250-byte limit. Deployments with one application per FPM master (one app per container/pod) were not affected. Reported by @brx-zyy. Advisory: GHSA-fcvg-9rpj-6j3m.

### Added

- `cache_namespace` config (`IAM_AUTH_CACHE_NAMESPACE`). Defaults to a hash of `base_path()` and `app.name`. The AWS identity is always part of the key, also when the namespace is set explicitly.
- `apcu` config (`IAM_AUTH_APCU`, default `true`) to opt out of APCu when an FPM master is shared with untrusted code. Accepts `true`/`false`, `on`/`off`, `yes`/`no`, `1`/`0`; any other value disables APCu.
- `AwsCredentialCache::cacheKey()` returns the effective credential key.

### Upgrade notes

Upgrading is a version bump. The first request per FPM master after deploy is a cache miss (new keys). Entries under the old keys expire on their own TTL. `RdsTokenProvider::cacheKey()` now returns the namespaced key.

If you published `config/iam-auth.php`, add the new `apcu` entry from the package config, which parses `IAM_AUTH_APCU` with `FILTER_VALIDATE_BOOL`. A published file without the key gets it from the package; a copied `(bool) env('IAM_AUTH_APCU', true)` line treats `off` and `no` as `true`.

The key now includes `HOME` and every `AWS_*` env var. Processes whose AWS env differs (for example CLI workers and FPM, or different ECS tasks sharing a Redis `cache_store`) no longer share cached entries, so expect one extra credential fetch per distinct environment.

Every application under the same FPM master must upgrade. A 2.0.x application keeps the fixed keys and still shares them with other 2.0.x applications on that master.

## [2.0.2] - 2026-05-21

### Fixed

- `RdsTokenProvider` no longer wraps credentials in `fn () => $credentials`. The closure returned a raw `Credentials`, but `AuthTokenGenerator::createToken()` calls `$provider()->wait()` expecting a `PromiseInterface` — `Credentials` has no `wait()`, so token generation broke. Pass `$credentials` directly; the SDK wraps it in a `FulfilledPromise` itself. Regression introduced in v2.0.1.

## [2.0.1] - 2026-05-18

### Fixed

- RDS auth rejections caused by AWS credentials rotating server-side while a token cache entry signed with the old session was still valid. Previously, every connection in the cache window served the dead token until eviction (could be hours). Token cache entries now carry a `sig_kid` fingerprint (truncated SHA-256 of `AccessKeyId + SecurityToken`); on read, the package compares against the current credentials' fingerprint and regenerates the token on mismatch.
- `IAM_AUTH_CREDENTIALS_EXPIRY_BUFFER` with non-numeric or negative values silently coerced to 0, disabling the buffer. Invalid values now fall back to the package default with a boot-time `Log::warning`.
- Auth-rejection detection switched from locale-sensitive message substrings to structured error codes (`errorInfo[0]` SQLSTATE class 28 for PostgreSQL, `errorInfo[1] === 1045` for MySQL/MariaDB).

### Added

- `iam-auth.credentials_expiry_buffer` config key and `IAM_AUTH_CREDENTIALS_EXPIRY_BUFFER` env var (default 10s) for tuning how aggressively cached credentials are evicted before their stated expiration.
- `iam-auth.rds-auth-rejected` warning channel, fires unconditionally on any RDS auth rejection, carrying the cached credential state at the moment of rejection. Covers MySQL/MariaDB native code 1045 and PostgreSQL SQLSTATE class 28.
- `iam-auth.credentials-expired-on-arrival` warning channel for the rare case when the SDK provider returns already-expired credentials.
- Opt-in `IAM_AUTH_DEBUG=true` enables per-`getToken` debug trace via the `iam-auth.token-access` log channel.
- PostgreSQL connector now participates in auth-rejection observability alongside MySQL/MariaDB.

### Changed

- Credentials with `null` expiration are no longer cached. Previously stored with an arbitrary 3600s TTL despite the unknown lifetime.
- Default `credentials_expiry_buffer` lowered from a hardcoded 60s to a configurable 10s. With `sig_kid` rotation detection now the primary defense, a smaller buffer is appropriate and avoids forcing an agent hit during the last seconds of every short session cycle.
- Auth-rejection warning channel renamed from `iam-auth.rds-rejected-1045` to `iam-auth.rds-auth-rejected` (the previous name was MySQL-specific; the new name covers PostgreSQL too).
- Token cache reads / writes through the AWS SDK credential resolution path now resolve credentials once per `getToken` call (was: twice on cache miss, once via `currentSigKid` and once inside `AuthTokenGenerator::createToken`). Eliminates a small race window where rotation between the two resolves could store an inconsistent `sig_kid`.

## [2.0.0] - 2026-03-26

### Added
- AWS credential caching for PHP-FPM environments (APCu-first strategy)
- Cached SDK credentials benefit all AWS services (S3, SQS, SES, etc.)
- `cache_store` now also caches resolved AWS SDK credentials (separate cache keys and TTLs)
- Integration with `aws/aws-sdk-php-laravel`: extends the SDK singleton with cached credentials
- `credential_provider` config now applies to all AWS SDK operations, not just RDS

### Changed
- Renamed package from `hackthebox/laravel-rds-iam-auth` to `hackthebox/laravel-iam-auth`
- Namespace changed from `Hackthebox\RdsIamAuth` to `Hackthebox\IamAuth`
- Config file renamed from `rds-iam-auth.php` to `iam-auth.php`
- Environment variables renamed from `RDS_IAM_*` to `IAM_AUTH_*`
- Class names updated (e.g. `RdsIamMySqlConnector` to `IamMySqlConnector`)

### Migration from v1.x
1. Update composer.json: `hackthebox/laravel-rds-iam-auth` to `hackthebox/laravel-iam-auth`
2. Rename published config: `config/rds-iam-auth.php` to `config/iam-auth.php`
3. Update env vars: `RDS_IAM_*` to `IAM_AUTH_*`
4. If referencing classes directly, update namespace from `Hackthebox\RdsIamAuth` to `Hackthebox\IamAuth`

## [1.1.0] - 2026-03-20

### Added
- Configurable AWS credential provider via `credential_provider` config / `RDS_IAM_CREDENTIAL_PROVIDER` env var
- Supported providers: `default`, `environment`, `ecs`, `web_identity`, `instance_profile`, `sso`, `ini`

## [1.0.2] - 2026-03-06

### Fixed

- Fix bundled SSL CA path resolution when config file is published to the application's `config/` directory (`__DIR__` resolved to the wrong location)

## [1.0.1] - 2026-03-06

### Fixed

- Enable `MYSQL_ATTR_SSL_VERIFY_SERVER_CERT` on MySQL and MariaDB connectors to verify server identity, matching PostgreSQL's `verify-full` posture
- Validate PostgreSQL `sslmode` is at least `verify-ca`, rejecting insecure values like `prefer` or `disable`
- Validate port is within 1–65535 range to prevent nonsensical port 0
- Use `AWS_DEFAULT_REGION` consistently in README examples to match the package config fallback chain

## [1.0.0] - 2026-03-06

### Added

- RDS IAM authentication connectors for MySQL, MariaDB, and PostgreSQL
- Automatic IAM auth token generation via AWS SDK when `use_iam_auth` is enabled on a database connection
- Token caching via APCu (preferred) or configurable Laravel cache store
- Circular dependency detection for `database` and `dynamodb` cache stores
- Bundled AWS RDS global CA certificate (`global-bundle.pem`)
- Input validation with clear error messages for missing `host`, `username`, or `region`
- Error handling on token generation with actionable `RuntimeException` context
- PostgreSQL `sslmode` enforced to `verify-full` by default via `pgsql_sslmode` package config
- PHPStan static analysis at level 6 with Larastan
- Support for PHP 8.2, 8.3, and 8.4
- Support for Laravel 11 and 12

[Unreleased]: https://github.com/hackthebox/laravel-iam-auth/compare/v2.1.0...HEAD
[2.1.0]: https://github.com/hackthebox/laravel-iam-auth/compare/v2.0.2...v2.1.0
[2.0.2]: https://github.com/hackthebox/laravel-iam-auth/compare/v2.0.1...v2.0.2
[2.0.1]: https://github.com/hackthebox/laravel-iam-auth/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/hackthebox/laravel-iam-auth/compare/v1.1.0...v2.0.0
[1.1.0]: https://github.com/hackthebox/laravel-iam-auth/compare/v1.0.2...v1.1.0
[1.0.2]: https://github.com/hackthebox/laravel-iam-auth/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/hackthebox/laravel-iam-auth/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/hackthebox/laravel-iam-auth/releases/tag/v1.0.0
