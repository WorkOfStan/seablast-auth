<?php

/**
 * SeablastConfiguration structure accepts all values, however only the expected ones are processed.
 * The usage of constants defined in the SeablastConstant class is encouraged for the sake of hinting within IDE.
 */

use Seablast\Auth\AuthConstant;
use Seablast\Seablast\SeablastConfiguration;
use Seablast\Seablast\SeablastConstant;
use Tracy\Debugger;

return static function (SeablastConfiguration $SBConfig): void {
    // Core may dump the controller, including POST data, before UserModel processes the request.
    $hidden = ['loginCode', 'cf-turnstile-response'];
    Debugger::$keysToHide = array_values(array_unique(array_merge(Debugger::$keysToHide, $hidden)));
    $screen = Debugger::getBlueScreen();
    $screen->keysToHide = array_values(array_unique(array_merge($screen->keysToHide, $hidden)));

    $SBConfig->flag
        // Enable only with spam protection on public sites. See README "Cloudflare Turnstile" for all three settings.
        ->deactivate(AuthConstant::FLAG_USE_EMAIL_LOGIN)
        ->deactivate(AuthConstant::FLAG_USE_EMAIL_LOGIN_CODE) // Requires HTTPS and EmailLoginCodeSecret::configure().
        ->activate(AuthConstant::FLAG_USE_SOCIAL_LOGIN) // actual social login requires AuthApp:..social.._ID
        // - AuthApp:GOOGLE_CLIENT_ID
        // - AuthApp:FACEBOOK_APP_ID
        // - AuthApp:FACEBOOK_APP_SECRET
        ->activate(AuthConstant::FLAG_REMEMBER_ME_COOKIE) // TODO check which default makes more sense
    ;
    $SBConfig
        // Rolling email code limits per 15 minutes, except account failures per 30 minutes.
        ->setInt(AuthConstant::EMAIL_CODE_REQUEST_ACCOUNT_LIMIT, 3)
        ->setInt(AuthConstant::EMAIL_CODE_REQUEST_IP_LIMIT, 20)
        ->setInt(AuthConstant::EMAIL_CODE_REQUEST_APP_LIMIT, 200)
        ->setInt(AuthConstant::EMAIL_CODE_FAILURE_ACCOUNT_LIMIT, 15)
        ->setInt(AuthConstant::EMAIL_CODE_FAILURE_IP_LIMIT, 50)
        ->setInt(AuthConstant::EMAIL_CODE_FAILURE_APP_LIMIT, 500)
        ->setString(SeablastConstant::SB_IDENTITY_MANAGER, '\Seablast\Auth\IdentityManager')
        ->setString(AuthConstant::BUTTON_EMAIL_LOGIN, 'Přihlásit se')
        ->setString(AuthConstant::BUTTON_EMAIL_REGISTRATION, 'Potvrdit registraci')
        ->setString(AuthConstant::FACEBOOK_API_VERSION, 'v27.0')
        // /api/social-login is a single end-point , differentiation by provider is done in the parameter provider;
        // so far just facebook, google
        ->setArrayArrayString(
            SeablastConstant::APP_MAPPING,
            '/api/social-login',
            [
                'model' => '\Seablast\Auth\Models\ApiSocialLoginModel',
            ]
        )
        // Database
        //    ->setString(SeablastConstant::SB_PHINX_ENVIRONMENT, 'testing')
        // Expected route for the page where user can log-in/log-out
        ->setString(AuthConstant::USER_ROUTE, '/user')
        ->setArrayArrayString(
            SeablastConstant::APP_MAPPING,
            '/user', // page slug, i.e. URL representation
            [
                'template' => '../vendor/seablast/auth/views/user', // template used by the View component
                'model' => '\Seablast\Auth\UserModel',
            ]
        )
    ;
};
