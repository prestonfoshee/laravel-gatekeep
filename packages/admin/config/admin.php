<?php

declare(strict_types=1);

return [
    /*
     | Routes are registered under this prefix. The core SSO routes stay in
     | routes/gatekeep.php and are not moved here.
     */
    'route_prefix' => 'sso/admin',

    /*
     | `web` starts the session. `auth` sends guests to the login route.
     | AuthorizeManageSso is always appended and checks the manageSso gate.
     */
    'middleware' => ['web', 'auth'],

    'register_routes' => true,
];
