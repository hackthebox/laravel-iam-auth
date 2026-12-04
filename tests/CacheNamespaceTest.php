<?php

namespace Hackthebox\IamAuth\Tests;

use Aws\Credentials\Credentials;
use Hackthebox\IamAuth\AwsCredentialCache;
use Hackthebox\IamAuth\CacheNamespace;
use Hackthebox\IamAuth\IamAuthServiceProvider;
use Hackthebox\IamAuth\RdsTokenProvider;
use Orchestra\Testbench\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;

class CacheNamespaceTest extends TestCase
{
    /** Simulates one APCu segment shared by every pool under a single FPM master. */
    public static array $sharedApcu = [];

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
        $a = AwsCredentialCache::cacheKey();
        putenv("$name=value-b");

        $this->assertNotSame($a, AwsCredentialCache::cacheKey());
    }

    /**
     * Under mod_php, Apache SetEnv values reach $_SERVER and getenv($name),
     * which the SDK calls, but not getenv() without arguments.
     */
    public function test_key_differs_by_aws_var_only_present_in_server(): void
    {
        try {
            $_SERVER['AWS_PROFILE'] = 'vhost-a';
            $a = AwsCredentialCache::cacheKey();
            $_SERVER['AWS_PROFILE'] = 'vhost-b';

            $this->assertNotSame($a, AwsCredentialCache::cacheKey());
        } finally {
            unset($_SERVER['AWS_PROFILE']);
        }
    }

    public function test_keys_fit_memcached_limits(): void
    {
        config(['iam-auth.cache_namespace' => 'billing api']);
        $host = 'my-application-prod-cluster.cluster-c1a2b3c4d5e6.eu-central-1.rds.amazonaws.com';

        $this->assertMatchesRegularExpression(
            '/^rds_iam:[0-9a-f]{32}$/',
            RdsTokenProvider::cacheKey($host, 3306, 'app_user', 'eu-central-1'),
        );
        $this->assertMatchesRegularExpression('/^iam_auth:aws_credentials:[0-9a-f]{32}$/', AwsCredentialCache::cacheKey());
    }

    public function test_key_ignores_non_aws_env_vars(): void
    {
        putenv('IAM_AUTH_TEST_UNRELATED=value-a');
        $a = AwsCredentialCache::cacheKey();
        putenv('IAM_AUTH_TEST_UNRELATED=value-b');

        $this->assertSame($a, AwsCredentialCache::cacheKey());
    }

    public function test_token_cache_apcu_is_used_when_extension_loaded_and_enabled(): void
    {
        config(['iam-auth.apcu' => true]);

        $this->assertTrue($this->tokenProviderWithApcuExtensionLoaded()->apcuOn());
    }

    public function test_token_cache_apcu_can_be_disabled_by_config(): void
    {
        config(['iam-auth.apcu' => false]);

        $this->assertFalse($this->tokenProviderWithApcuExtensionLoaded()->apcuOn());
    }

    private function tokenProviderWithApcuExtensionLoaded(): RdsTokenProvider
    {
        return new class (fn () => null) extends RdsTokenProvider {
            public function apcuOn(): bool
            {
                return $this->apcuAvailable();
            }

            protected function apcuExtensionLoaded(): bool
            {
                return true;
            }
        };
    }

    protected function getPackageProviders($app): array
    {
        return [IamAuthServiceProvider::class];
    }

    public function test_credential_key_is_never_the_bare_prefix(): void
    {
        $this->assertNotSame(AwsCredentialCache::CACHE_KEY, AwsCredentialCache::cacheKey());
        $this->assertStringStartsWith(AwsCredentialCache::CACHE_KEY.':', AwsCredentialCache::cacheKey());
    }

    public function test_token_key_differs_by_each_connection_part(): void
    {
        $keys = [
            RdsTokenProvider::cacheKey('h', 3306, 'u', 'r'),
            RdsTokenProvider::cacheKey('h2', 3306, 'u', 'r'),
            RdsTokenProvider::cacheKey('h', 3307, 'u', 'r'),
            RdsTokenProvider::cacheKey('h', 3306, 'u2', 'r'),
            RdsTokenProvider::cacheKey('h', 3306, 'u', 'r2'),
            RdsTokenProvider::cacheKey('h:3306', 3306, 'u', 'r'),
        ];

        $this->assertSame($keys, array_unique($keys));
    }

    public function test_namespace_is_stable_for_the_same_application(): void
    {
        $this->assertSame(CacheNamespace::resolve(), CacheNamespace::resolve());
    }

    public function test_namespace_differs_by_base_path(): void
    {
        $a = CacheNamespace::resolve();
        $this->app->setBasePath('/srv/app-b');

        $this->assertNotSame($a, CacheNamespace::resolve());
    }

    public function test_namespace_differs_by_app_name(): void
    {
        config(['app.name' => 'app-a']);
        $a = CacheNamespace::resolve();
        config(['app.name' => 'app-b']);

        $this->assertNotSame($a, CacheNamespace::resolve());
    }

    public function test_key_differs_by_credential_provider(): void
    {
        config(['iam-auth.credential_provider' => 'default']);
        $a = AwsCredentialCache::cacheKey();
        config(['iam-auth.credential_provider' => 'ecs']);

        $this->assertNotSame($a, AwsCredentialCache::cacheKey());
    }

    public function test_key_differs_by_aws_identity_env(): void
    {
        putenv('AWS_PROFILE=pool-a');
        $credA = AwsCredentialCache::cacheKey();
        $tokenA = RdsTokenProvider::cacheKey('h', 3306, 'u', 'r');
        putenv('AWS_PROFILE=pool-b');

        $this->assertNotSame($credA, AwsCredentialCache::cacheKey());
        $this->assertNotSame($tokenA, RdsTokenProvider::cacheKey('h', 3306, 'u', 'r'));
    }

    public function test_explicit_namespace_is_used(): void
    {
        $derived = AwsCredentialCache::cacheKey();
        config(['iam-auth.cache_namespace' => 'billing-api']);
        $a = AwsCredentialCache::cacheKey();
        $this->app->setBasePath('/srv/release-2');

        $this->assertNotSame($derived, $a);
        $this->assertSame($a, AwsCredentialCache::cacheKey());
    }

    public function test_explicit_namespace_key_differs_by_aws_identity_env(): void
    {
        config(['iam-auth.cache_namespace' => 'api']);

        putenv('AWS_PROFILE=pool-a');
        $a = AwsCredentialCache::cacheKey();
        putenv('AWS_PROFILE=pool-b');

        $this->assertNotSame($a, AwsCredentialCache::cacheKey());
    }

    public function test_apcu_is_used_when_extension_loaded_and_enabled(): void
    {
        config(['iam-auth.apcu' => true]);

        $this->assertTrue($this->cacheWithApcuExtensionLoaded()->apcuOn());
    }

    public function test_apcu_can_be_disabled_by_config(): void
    {
        config(['iam-auth.apcu' => false]);

        $this->assertFalse($this->cacheWithApcuExtensionLoaded()->apcuOn());
    }

    /** @return array<string, array{?string, bool}> */
    public static function apcuEnvValues(): array
    {
        return [
            'unset' => [null, true],
            'true' => ['true', true],
            'on' => ['on', true],
            'false' => ['false', false],
            'off' => ['off', false],
            'no' => ['no', false],
            '0' => ['0', false],
            'unrecognised' => ['disabled', false],
        ];
    }

    #[DataProvider('apcuEnvValues')]
    public function test_apcu_env_value_is_parsed_as_boolean(?string $value, bool $expected): void
    {
        $this->setEnv('IAM_AUTH_APCU', $value);

        try {
            $config = require __DIR__.'/../config/iam-auth.php';
        } finally {
            $this->setEnv('IAM_AUTH_APCU', null);
        }

        $this->assertSame($expected, $config['apcu']);
    }

    /**
     * Regression for the reported issue: two applications under one FPM master,
     * one shared APCu segment. App B must not resolve App A's credentials.
     */
    public function test_co_hosted_applications_do_not_share_credentials(): void
    {
        $this->app->setBasePath('/srv/app-a');
        $this->sharedCache()->resolve(fn () => new Credentials('ASIA_APP_A', 'a', null, time() + 3600));

        $this->app->setBasePath('/srv/app-b');
        $calls = 0;
        $resolved = $this->sharedCache()->resolve(function () use (&$calls) {
            $calls++;
            return new Credentials('ASIA_APP_B', 'b', null, time() + 3600);
        });

        $this->assertSame('ASIA_APP_B', $resolved->getAccessKeyId());
        $this->assertSame(1, $calls, 'App B must resolve its own credentials, not App A cache entry');
    }

    /**
     * Two FPM pools serve the same code directory with the same APP_NAME and
     * pick their AWS identity through per-pool env (env[AWS_PROFILE]).
     */
    public function test_pools_sharing_a_code_directory_do_not_share_credentials(): void
    {
        putenv('AWS_PROFILE=pool-a');
        $this->sharedCache()->resolve(fn () => new Credentials('ASIA_POOL_A', 'a', null, time() + 3600));

        putenv('AWS_PROFILE=pool-b');
        $resolved = $this->sharedCache()->resolve(fn () => new Credentials('ASIA_POOL_B', 'b', null, time() + 3600));

        $this->assertSame('ASIA_POOL_B', $resolved->getAccessKeyId());
    }

    private function cacheWithApcuExtensionLoaded(): AwsCredentialCache
    {
        return new class () extends AwsCredentialCache {
            public function apcuOn(): bool
            {
                return $this->apcuAvailable();
            }

            protected function apcuExtensionLoaded(): bool
            {
                return true;
            }
        };
    }

    private function setEnv(string $name, ?string $value): void
    {
        if ($value === null) {
            putenv($name);
            unset($_ENV[$name], $_SERVER[$name]);

            return;
        }

        putenv("$name=$value");
        $_ENV[$name] = $_SERVER[$name] = $value;
    }

    private function sharedCache(): AwsCredentialCache
    {
        return new class () extends AwsCredentialCache {
            protected function apcuAvailable(): bool
            {
                return true;
            }

            protected function apcuFetch(string $key): mixed
            {
                return CacheNamespaceTest::$sharedApcu[$key] ?? false;
            }

            protected function apcuStore(string $key, mixed $value, int $ttl): void
            {
                CacheNamespaceTest::$sharedApcu[$key] = $value;
            }
        };
    }
}
