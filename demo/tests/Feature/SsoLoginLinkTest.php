<?php

namespace Tests\Feature;

use App\Support\DemoTenants;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Inertia\Testing\AssertableInertia as Assert;
use Tests\TestCase;

class SsoLoginLinkTest extends TestCase
{
    use RefreshDatabase;

    public function test_acme_login_offers_the_saml_connection(): void
    {
        config(['gatekeep.subdomain.base_domain' => 'test']);
        $this->seed();

        $response = $this->get('http://acme.test/login');

        $response->assertOk();
        $response->assertInertia(fn (Assert $page) => $page
            ->component('Auth/Login')
            ->where('sso.tenant', 'acme')
            ->where('sso.protocol', 'saml')
            ->where('sso.url', fn (string $url): bool => str_contains($url, DemoTenants::ACME_CONNECTION_ID)
                && str_contains($url, 'force_authn=1')));
    }

    public function test_globex_login_offers_the_oidc_connection(): void
    {
        config(['gatekeep.subdomain.base_domain' => 'test']);
        $this->seed();

        $response = $this->get('http://globex.test/login');

        $response->assertOk();
        $response->assertInertia(fn (Assert $page) => $page
            ->component('Auth/Login')
            ->where('sso.tenant', 'globex')
            ->where('sso.protocol', 'oidc')
            ->where('sso.url', fn (string $url): bool => str_contains($url, DemoTenants::GLOBEX_CONNECTION_ID)
                && str_contains($url, 'force_authn=1')));
    }
}
