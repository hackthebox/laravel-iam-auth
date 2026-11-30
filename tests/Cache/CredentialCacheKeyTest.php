<?php

namespace Hackthebox\IamAuth\Tests\Cache;

use Aws\Credentials\Credentials;
use GuzzleHttp\Promise\Create;
use Hackthebox\IamAuth\Cache\AwsCredentialCacheStore;
use Hackthebox\IamAuth\Cache\CachedCredentialProvider;
use Hackthebox\IamAuth\Cache\CredentialCacheKey;
use Hackthebox\IamAuth\IamAuthServiceProvider;
use Orchestra\Testbench\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;
use ReflectionProperty;

class CredentialCacheKeyTest extends TestCase
{
    /** Simulates one APCu segment shared by every pool under a single FPM master. */
    private static array $sharedApcu = [];

    private const TOUCHED_VARS = [
        'AWS_PROFILE',
        'AWS_ROLE_ARN',
        'AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE',
        'AWS_NOT_YET_INVENTED_SETTING',
        'HOME',
        'IAM_AUTH_TEST_UNRELATED',
    ];

    /** @var array<string, string|false> */
    private array $originalEnv = [];

    protected function setUp(): void
    {
        parent::setUp();
        self::$sharedApcu = [];
        foreach (self::TOUCHED_VARS as $name) {
            $this->originalEnv[$name] = getenv($name);
        }
        putenv('AWS_PROFILE');
    }

    protected function tearDown(): void
    {
        foreach ($this->originalEnv as $name => $value) {
            putenv($value === false ? $name : "$name=$value");
        }
        parent::tearDown();
    }

    /** @return array<string, array{string}> */
    public static function identityVars(): array
    {
        $vars = ['AWS_PROFILE', 'AWS_ROLE_ARN', 'AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE', 'AWS_NOT_YET_INVENTED_SETTING', 'HOME'];

        return array_combine($vars, array_map(fn ($v) => [$v], $vars));
    }

    #[DataProvider('identityVars')]
    public function test_key_differs_by_aws_env_var(string $name): void
    {
        putenv("$name=value-a");
        $a = CredentialCacheKey::resolve();
        putenv("$name=value-b");

        $this->assertNotSame($a, CredentialCacheKey::resolve());
    }

    /**
     * Under mod_php, Apache SetEnv values reach $_SERVER and getenv($name),
     * which the SDK calls, but not getenv() without arguments.
     */
    public function test_key_differs_by_aws_var_only_present_in_server(): void
    {
        try {
            $_SERVER['AWS_PROFILE'] = 'vhost-a';
            $a = CredentialCacheKey::resolve();
            $_SERVER['AWS_PROFILE'] = 'vhost-b';

            $this->assertNotSame($a, CredentialCacheKey::resolve());
        } finally {
            unset($_SERVER['AWS_PROFILE']);
        }
    }

    public function test_key_fits_memcached_limits(): void
    {
        config(['iam-auth.cache_namespace' => str_repeat('billing api ', 30)]);

        $this->assertMatchesRegularExpression(
            '/^'.AwsCredentialCacheStore::CACHE_KEY.':[0-9a-f]{32}$/',
            CredentialCacheKey::resolve(),
        );
    }

    public function test_key_ignores_non_aws_env_vars(): void
    {
        putenv('IAM_AUTH_TEST_UNRELATED=value-a');
        $a = CredentialCacheKey::resolve();
        putenv('IAM_AUTH_TEST_UNRELATED=value-b');

        $this->assertSame($a, CredentialCacheKey::resolve());
    }

    protected function getPackageProviders($app): array
    {
        return [IamAuthServiceProvider::class];
    }

    public function test_key_is_never_the_bare_prefix(): void
    {
        $key = CredentialCacheKey::resolve();

        $this->assertNotSame(AwsCredentialCacheStore::CACHE_KEY, $key);
        $this->assertStringStartsWith(AwsCredentialCacheStore::CACHE_KEY.':', $key);
    }

    public function test_key_is_stable_for_the_same_application(): void
    {
        $this->assertSame(CredentialCacheKey::resolve(), CredentialCacheKey::resolve());
    }

    public function test_key_differs_by_base_path(): void
    {
        $a = CredentialCacheKey::resolve();
        $this->app->setBasePath('/srv/app-b');
        $b = CredentialCacheKey::resolve();

        $this->assertNotSame($a, $b);
    }

    public function test_key_differs_by_app_name(): void
    {
        config(['app.name' => 'app-a']);
        $a = CredentialCacheKey::resolve();
        config(['app.name' => 'app-b']);
        $b = CredentialCacheKey::resolve();

        $this->assertNotSame($a, $b);
    }

    public function test_key_differs_by_credential_provider(): void
    {
        config(['iam-auth.credential_provider' => 'default']);
        $a = CredentialCacheKey::resolve();
        config(['iam-auth.credential_provider' => 'ecs']);
        $b = CredentialCacheKey::resolve();

        $this->assertNotSame($a, $b);
    }

    public function test_key_differs_by_aws_identity_env(): void
    {
        putenv('AWS_PROFILE=pool-a');
        $a = CredentialCacheKey::resolve();
        putenv('AWS_PROFILE=pool-b');
        $b = CredentialCacheKey::resolve();

        $this->assertNotSame($a, $b);
    }

    public function test_explicit_namespace_is_used(): void
    {
        $derived = CredentialCacheKey::resolve();
        config(['iam-auth.cache_namespace' => 'billing-api']);
        $a = CredentialCacheKey::resolve();
        $this->app->setBasePath('/srv/release-2');

        $this->assertNotSame($derived, $a);
        $this->assertSame($a, CredentialCacheKey::resolve());
    }

    public function test_explicit_namespace_key_differs_by_aws_identity_env(): void
    {
        config(['iam-auth.cache_namespace' => 'api']);

        putenv('AWS_PROFILE=pool-a');
        $a = CredentialCacheKey::resolve();
        putenv('AWS_PROFILE=pool-b');
        $b = CredentialCacheKey::resolve();

        $this->assertNotSame($a, $b);
    }

    public function test_empty_namespace_falls_back_to_derived(): void
    {
        config(['iam-auth.cache_namespace' => '']);

        $this->assertNotSame(AwsCredentialCacheStore::CACHE_KEY.':', CredentialCacheKey::resolve());
    }

    public function test_service_provider_wires_namespaced_key(): void
    {
        $provider = $this->app->make(CachedCredentialProvider::class);
        $key = (new ReflectionProperty($provider, 'cacheKey'))->getValue($provider);

        $this->assertSame(CredentialCacheKey::resolve(), $key);
    }

    /**
     * Regression for the reported issue: two applications under one FPM master,
     * one shared APCu segment. App B must not resolve App A's credentials.
     */
    public function test_co_hosted_applications_do_not_share_credentials(): void
    {
        $this->app->setBasePath('/srv/app-a');
        $keyA = CredentialCacheKey::resolve();
        $this->app->setBasePath('/srv/app-b');
        $keyB = CredentialCacheKey::resolve();

        $credsA = new Credentials('ASIA_APP_A', 'secret-a', null, time() + 3600);
        $credsB = new Credentials('ASIA_APP_B', 'secret-b', null, time() + 3600);

        $appA = new CachedCredentialProvider(static fn () => Create::promiseFor($credsA), $this->sharedStore(), $keyA);
        $this->assertSame('ASIA_APP_A', $appA()->wait()->getAccessKeyId());

        $calls = 0;
        $appB = new CachedCredentialProvider(
            static function () use (&$calls, $credsB) {
                $calls++;
                return Create::promiseFor($credsB);
            },
            $this->sharedStore(),
            $keyB,
        );

        $this->assertSame('ASIA_APP_B', $appB()->wait()->getAccessKeyId());
        $this->assertSame(1, $calls, 'App B must resolve its own credentials, not App A cache entry');
    }

    /**
     * Two FPM pools serve the same code directory with the same APP_NAME and
     * pick their AWS identity through per-pool env (env[AWS_PROFILE]).
     */
    public function test_pools_sharing_a_code_directory_do_not_share_credentials(): void
    {
        putenv('AWS_PROFILE=pool-a');
        $keyA = CredentialCacheKey::resolve();
        putenv('AWS_PROFILE=pool-b');
        $keyB = CredentialCacheKey::resolve();

        $credsA = new Credentials('ASIA_POOL_A', 'secret-a', null, time() + 3600);
        $credsB = new Credentials('ASIA_POOL_B', 'secret-b', null, time() + 3600);

        $poolA = new CachedCredentialProvider(static fn () => Create::promiseFor($credsA), $this->sharedStore(), $keyA);
        $this->assertSame('ASIA_POOL_A', $poolA()->wait()->getAccessKeyId());

        $poolB = new CachedCredentialProvider(static fn () => Create::promiseFor($credsB), $this->sharedStore(), $keyB);
        $this->assertSame('ASIA_POOL_B', $poolB()->wait()->getAccessKeyId());
    }

    private function sharedStore(): AwsCredentialCacheStore
    {
        return new class () extends AwsCredentialCacheStore {
            protected function apcuAvailable(): bool
            {
                return true;
            }

            protected function apcuFetch(string $key): mixed
            {
                return CredentialCacheKeyTest::apcu()[$key] ?? false;
            }

            protected function apcuStore(string $key, mixed $value, int $ttl): bool
            {
                CredentialCacheKeyTest::apcuPut($key, $value);
                return true;
            }

            protected function apcuDelete(string $key): bool
            {
                CredentialCacheKeyTest::apcuPut($key, null);
                return true;
            }
        };
    }

    public static function apcu(): array
    {
        return array_filter(self::$sharedApcu, static fn ($v) => $v !== null);
    }

    public static function apcuPut(string $key, mixed $value): void
    {
        self::$sharedApcu[$key] = $value;
    }
}
