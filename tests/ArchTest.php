<?php

declare(strict_types=1);

use Gatekeep\Contracts\AttributeMapper;
use Gatekeep\Contracts\ConnectionRepository;
use Gatekeep\Contracts\ProtocolDriver;
use Gatekeep\Contracts\ReplayGuard;
use Gatekeep\Contracts\TenantResolver;
use Gatekeep\Contracts\UserProvisioner;
use Gatekeep\DriverManager;
use Gatekeep\Exceptions\SsoException;
use Gatekeep\Facades\Gatekeep as GatekeepFacade;
use Gatekeep\Gatekeep;
use Gatekeep\GatekeepServiceProvider;
use Gatekeep\Http\Middleware\RedirectIfSsoRequired;
use Gatekeep\Integrations\Stancl\StanclTenantResolver;
use Illuminate\Database\Eloquent\Model;

arch()->expect('Gatekeep')->toUseStrictTypes();

arch('debugging functions are not used')
    ->expect(['dd', 'dump'])
    ->not->toBeUsed();

arch('contracts are interfaces')
    ->expect('Gatekeep\Contracts')
    ->toBeInterfaces();

arch('models are final eloquent models')
    ->expect('Gatekeep\Models')
    ->toBeFinal()
    ->toExtend(Model::class);

arch('resolvers are final')
    ->expect('Gatekeep\Resolvers')
    ->toBeFinal()
    ->toImplement(TenantResolver::class);

arch('repositories are final')
    ->expect('Gatekeep\Repositories')
    ->toBeFinal()
    ->toImplement(ConnectionRepository::class);

arch('events are final readonly classes')
    ->expect('Gatekeep\Events')
    ->toBeFinal()
    ->toBeReadonly();

arch('attribute mappers are final')
    ->expect('Gatekeep\Attributes')
    ->toBeFinal()
    ->toImplement(AttributeMapper::class);

arch('provisioners are final')
    ->expect('Gatekeep\Provisioning')
    ->toBeFinal()
    ->toImplement(UserProvisioner::class);

arch('model concerns are traits')
    ->expect('Gatekeep\Concerns')
    ->toBeTraits();

arch('value objects are final readonly classes')
    ->expect('Gatekeep\ValueObjects')
    ->toBeFinal()
    ->toBeReadonly();

arch('support classes are final')
    ->expect('Gatekeep\Support')
    ->toBeFinal();

arch('enums are string backed')
    ->expect('Gatekeep\Enums')
    ->toBeStringBackedEnums();

arch('sso exceptions are final')
    ->expect('Gatekeep\Exceptions')
    ->toBeFinal()
    ->ignoring(SsoException::class);

arch('saml classes are final')
    ->expect('Gatekeep\Saml')
    ->toBeFinal();

arch('the saml driver implements the protocol contract')
    ->expect('Gatekeep\Saml\SamlDriver')
    ->toImplement(ProtocolDriver::class);

arch('oidc classes are final')
    ->expect('Gatekeep\Oidc')
    ->toBeFinal();

arch('the oidc driver implements the protocol contract')
    ->expect('Gatekeep\Oidc\OidcDriver')
    ->toImplement(ProtocolDriver::class);

arch('the stancl resolver is a final tenant resolver')
    ->expect(StanclTenantResolver::class)
    ->toBeFinal()
    ->toImplement(TenantResolver::class);

arch('sso middleware is final')
    ->expect(RedirectIfSsoRequired::class)
    ->toBeFinal();

arch('connection config validators are final')
    ->expect('Gatekeep\Validation')
    ->toBeFinal();

arch('replay guards are final')
    ->expect('Gatekeep\Replay')
    ->toBeFinal()
    ->toImplement(ReplayGuard::class);

arch('http classes are final')
    ->expect('Gatekeep\Http')
    ->toBeFinal();

arch('admin http classes are final')
    ->expect('Gatekeep\Admin\Http')
    ->toBeFinal()
    ->ignoring('Gatekeep\Admin\Http\Requests\Concerns');

arch('admin request concerns are traits')
    ->expect('Gatekeep\Admin\Http\Requests\Concerns')
    ->toBeTraits();

arch('admin support classes are final')
    ->expect('Gatekeep\Admin\Support')
    ->toBeFinal();

arch('admin connection input is final readonly')
    ->expect('Gatekeep\Admin\Support\ConnectionInput')
    ->toBeFinal()
    ->toBeReadonly();

arch('admin does not depend on inertia')
    ->expect('Gatekeep\Admin')
    ->not->toUse('Inertia');

arch('console commands are final')
    ->expect('Gatekeep\Console')
    ->toBeFinal();

arch('package entry points are final')
    ->expect([
        Gatekeep::class,
        DriverManager::class,
        GatekeepServiceProvider::class,
        GatekeepFacade::class,
    ])
    ->toBeFinal();
