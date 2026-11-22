<?php

namespace Hackthebox\IamAuth\Tests;

use Aws\Credentials\Credentials;
use Hackthebox\IamAuth\AwsCredentialCache;
use Hackthebox\IamAuth\CacheNamespace;
use Hackthebox\IamAuth\IamAuthServiceProvider;
use Hackthebox\IamAuth\RdsTokenProvider;
use Orchestra\Testbench\TestCase;

class CacheNamespaceTest extends TestCase
{
    /** Simulates one APCu segment shared by every pool under a single FPM master. */
    public static array $sharedApcu = [];

    protected function setUp(): void
    {
        parent::setUp();
        self::$sharedApcu = [];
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

    public function test_token_key_is_namespaced(): void
    {
        $this->assertStringStartsWith('rds_iam:h:3306:u:r:', RdsTokenProvider::cacheKey('h', 3306, 'u', 'r'));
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

    public function test_namespace_differs_by_credential_provider(): void
    {
        config(['iam-auth.credential_provider' => 'default']);
        $a = CacheNamespace::resolve();
        config(['iam-auth.credential_provider' => 'ecs']);

        $this->assertNotSame($a, CacheNamespace::resolve());
    }

    public function test_explicit_namespace_is_used(): void
    {
        config(['iam-auth.cache_namespace' => 'billing-api']);

        $this->assertSame(AwsCredentialCache::CACHE_KEY.':billing-api', AwsCredentialCache::cacheKey());
    }

    public function test_apcu_can_be_disabled_by_config(): void
    {
        config(['iam-auth.apcu' => false]);

        $cache = new class () extends AwsCredentialCache {
            public function apcuOn(): bool
            {
                return $this->apcuAvailable();
            }
        };

        $this->assertFalse($cache->apcuOn());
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
