# Seablast Auth

Seablast Auth adds passwordless email login and role-based authorization to
[Seablast for PHP](https://github.com/WorkOfStan/seablast) applications. Out of the box, it manages
sessions, Remember Me cookies, and user groups, with optional [Google and Facebook login](#social-login).

Maintainer rules and validation: [AGENTS.md](AGENTS.md).

## Installation

```sh
composer require seablast/auth
```

Seablast 0.2.5+ loads Auth's [conf/app.conf.php](conf/app.conf.php) automatically. It sets
`SeablastConstant::SB_IDENTITY_MANAGER` to `\Seablast\Auth\IdentityManager`. To use another
`IdentityManagerInterface` implementation, override the setting in your application's `conf/app.conf.php`
or `conf/app.conf.local.php`, which Seablast loads after Auth's defaults.

Run the [migrations](#database) and configure [email login](#minimal-configuration) or [social login](#social-login).
Custom templates must support [email confirmation](#application-template-upgrade).

Align PHP/MySQL timezones: comparisons combine PHP dates and SQL `CURRENT_TIMESTAMP`.
Pure SQL `INTERVAL` comparisons could avoid that coupling but would prevent caching those SQL responses.

## User management

Seablast uses role-based access control (RBAC). Each user account has exactly one role. The built-in roles are `admin`, `editor`, and `user`, with `user` as the default. Users may belong to multiple groups, such as those for subscription plans or promotions. Visitors who are not signed in are anonymous and can access only the resources the application makes public.

## Minimal configuration

> [!IMPORTANT]
> **Email login and registration requests are disabled by default.** When upgrading, activate
> `AuthConstant::FLAG_USE_EMAIL_LOGIN` even if you already use Turnstile. Without this flag,
> the bundled form is hidden and `UserModel` rejects direct requests for new links.
> Previously issued links remain valid until used or expired.

Configure the application's MySQL connection and run the [Auth migrations](#database).
For passwordless email login, include these settings in the application's `conf/app.conf.local.php`
configuration callback. Use a valid sender address accepted by your SMTP server. On public sites,
configure [Cloudflare Turnstile](#cloudflare-turnstile) or equivalent server-side protection to prevent spam.

```php
use Seablast\Auth\AuthConstant;
use Seablast\Seablast\SeablastConfiguration;
use Seablast\Seablast\SeablastConstant;

return static function (SeablastConfiguration $SBConfig): void {
    $SBConfig->flag
        ->activate(AuthConstant::FLAG_USE_EMAIL_LOGIN)
        ->activate(SeablastConstant::USER_MAIL_ENABLED);
    $SBConfig
        // Protect public forms. Omit all three Turnstile settings for local testing without a challenge.
        ->setString(AuthConstant::CLOUDFLARE_TURNSTILE_SITE_KEY, 'YOUR_PUBLIC_SITE_KEY')
        ->setString(AuthConstant::CLOUDFLARE_TURNSTILE_SECRET_KEY, 'YOUR_PRIVATE_SECRET_KEY')
        ->setString(AuthConstant::CLOUDFLARE_TURNSTILE_HOSTNAMES, 'example.com,www.example.com')
        // Seablast Auth configuration
        ->setString(SeablastConstant::FROM_MAIL_ADDRESS, 'no-reply@example.com')
        ->setString(AuthConstant::SUBJECT_EMAIL_LOGIN, 'Sign in to your account')
        ->setString(AuthConstant::TEXT_EMAIL_LOGIN, 'Use this link to sign in: %URL%')
        ->setString(AuthConstant::SUBJECT_EMAIL_REGISTRATION, 'Confirm your registration')
        ->setString(AuthConstant::TEXT_EMAIL_REGISTRATION, 'Use this link to confirm your registration: %URL%');
};
```

`USER_MAIL_ENABLED` controls delivery separately. Keep `%URL%` in both message bodies
so each email includes its sign-in link.
Seablast sends through `localhost:25` by default. If your SMTP relay uses a different host or port,
set `SeablastConstant::SB_SMTP_HOST` with `setString()` or `SeablastConstant::SB_SMTP_PORT` with `setInt()` as needed.

### One-time email codes

When you read mail on a phone but want to sign in on a computer, enter the eight-digit code
on the computer. The code only works in the browser session that requested it. The link still
works on another device. Both expire after 15 minutes and share one login. Entering a valid
code opens the same [confirmation](#email-login-confirmation-and-account-switching) as the link.
Cancellation leaves both valid. Five wrong attempts disable only the code.

Codes are off by default. Run the [migration](conf/db/migrations/20261219150000_add_email_login_codes.php)
before enabling them. Keep the email and Turnstile settings above. Generate a dedicated key once
with `php -r "echo bin2hex(random_bytes(32)), PHP_EOL;"`. Add these lines inside the existing
configuration callback in private, untracked `conf/app.conf.local.php` on every application node.

```php
\Seablast\Auth\EmailLoginCodeSecret::configure($SBConfig, 'REPLACE_WITH_64_HEX_DIGITS');
$SBConfig->flag->activate(AuthConstant::FLAG_USE_EMAIL_LOGIN_CODE);
```

Keep the same key across requests and nodes. Restrict file access and block web access to configuration.
Use the helper because framework diagnostics can dump configuration values. Disable request-body
logging and public debug output. The database holds an HMAC-SHA256 digest tied to the request.
The session keeps up to ten requests per application and a confirmation proof after verification.
Neither stores the plaintext code. Rotating the key invalidates pending codes and proofs and starts
new account and IP counters. Application counters and existing links remain valid.

Codes require HTTPS and `FLAG_USE_EMAIL_LOGIN`. Configure `SeablastConstant::SB_TRUSTED_PROXIES`
only for trusted reverse proxies. On HTTP or with a missing or malformed key, Auth logs a warning
and sends links only. Incomplete Turnstile settings block both forms. To roll back, disable the
code flag on all nodes before reverting the migration. Existing links need no conversion.

| Rolling limit        | Account     | Client IP   | Application  |
| -------------------- | ----------- | ----------- | ------------ |
| Emails issued        | 3 / 15 min  | 20 / 15 min | 200 / 15 min |
| Failed code attempts | 15 / 30 min | 50 / 15 min | 500 / 15 min |

The 120-second resend cooldown also applies. Auth sets all six defaults in
[conf/app.conf.php](conf/app.conf.php). If you construct a standalone configuration, run that
callback before applying overrides. In your application's `conf/app.conf.local.php`, use a positive integer, e.g.
`$SBConfig->setInt(AuthConstant::EMAIL_CODE_REQUEST_ACCOUNT_LIMIT, 4);`. Use
`EMAIL_CODE_REQUEST_` or `EMAIL_CODE_FAILURE_` followed by `ACCOUNT_LIMIT`, `IP_LIMIT` or
`APP_LIMIT`. Unresolved clients share one IP counter. The application scope covers a shared
set of auth tables. Suppressed requests show the same prompt. Rate storage errors block the
operation. Auth removes old events in batches on subsequent operations of the same kind.

## Usage

When a request needs a session, `SeablastController` initializes the configured identity manager with
the application's MySQLi adapter and checks authentication. This now applies to applications that
previously left `SB_IDENTITY_MANAGER` unset, including requests to public routes that use the default
session policy. Routes with a nonempty `roleIds` require an identity manager to enforce role access.

For a signed-in user, your model can read the user ID from
`$this->configuration->getInt(SeablastConstant::USER_ID)`.

If your code runs outside `SeablastController`, initialize the identity manager before checking authentication:

```php
    // Instantiate the IdentityManager class with `\mysqli`
    $identity = new IdentityManager($this->configuration->mysqli());
    // If prefix is used, inject it
    $identity->setTablePrefix($this->configuration->dbmsTablePrefix());
    // To make Remember Me cookies predictable and thus avoid conflicts, inject a cookie path
    $identity->setCookiePath($this->configuration->getString(SeablastConstant::SB_SESSION_SET_COOKIE_PARAMS_PATH));
```

### Restrict registration by email domain

To limit who can register, set the allowed domains in the application's `conf/app.conf.local.php`.
For example, a Pipedrive Reader deployment can add this to its configuration callback:

```php
$SBConfig->setArrayString(\Seablast\Auth\AuthConstant::REGISTRATION_ALLOWED_EMAIL_DOMAINS, [
    'company.example',
    'partner.example',
]);
```

Each entry is an exact email domain, matched without regard to case. List any allowed subdomains
individually. Omit the setting for open registration, or set it to `[]` to close registration.

The bundled email, Google, and Facebook login flows apply the same restriction. Social login uses
the email returned by the provider after token validation. The restriction applies until the first
successful sign-in. Accounts that have already signed in can keep signing in, even after their
domain is removed. An outstanding email link for a pending account requires the domain to be allowed
when the user confirms the link.

Code that instantiates `IdentityManager` for custom registration can pass the same list to
`setRegistrationAllowedEmailDomains()`. `login()` and `loginWithTrustedEmail()` throw
`RegistrationDomainDeniedException` for a denied first login, and `loginWithEmailToken()` returns
`false` if the pending account's domain is no longer allowed. `loginWithTrustedEmail()` owns the
InnoDB transaction that records the successful sign-in and creates the session.

### Social login

| Provider | Configuration / behavior                                                                                                                                                         |
| -------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Facebook | Set `FACEBOOK_APP_ID` and `FACEBOOK_APP_SECRET`. Seablast Auth verifies that the Facebook access token is valid for your app before using the email address to sign the user in. |
| Google   | `GOOGLE_CLIENT_ID`; bundled Google Identity Services integration uses One Tap                                                                                                    |

Disable with `->deactivate(AuthConstant::FLAG_USE_SOCIAL_LOGIN)`.
Core 0.2.22+ sends the provider token to `/api/social-login` through `window.sendAuthToken`.
When a registration domain is denied, the endpoint returns HTTP 403 with JSON code
`registration_domain_denied`. The bundled form uses the helper's optional `onFailure`
callback to display the same warning as email registration.
See [Routing](#routing) to configure the redirect after a successful social login.

### Database

Use [Seablast Dist](https://github.com/WorkOfStan/seablast-dist/blob/main/conf/phinx.dist.php) prepared Phinx configuration or manually
add the authentication migration path to the application's Phinx configuration:

```php
    'paths' => [
        'migrations' => [
            '%%PHINX_CONFIG_DIR%%/db/migrations',
            '%%PHINX_CONFIG_DIR%%/../vendor/seablast/auth/conf/db/migrations',
        ],
        'seeds' => '%%PHINX_CONFIG_DIR%%/db/seeds'
    ],
```

Avoid conflicts with these application-prefixed tables:

| Migration family  | Tables                                             |
| ----------------- | -------------------------------------------------- |
| User              | `users`, `roles`, `email_token`, `session_user`    |
| Email code limits | `email_login_rate_limit`, `email_login_rate_event` |
| User groups       | `group`, `user_group`, `group_activation_tokens`   |

**InnoDB is required** for foreign keys, confirmed login transactions, and row locks.
Phinx's MySQL adapter defaults to InnoDB when no engine is specified. Before upgrading,
check actual engines with `SHOW TABLE STATUS FROM your_database`, accounting for prefixes.
Convert non-InnoDB/custom-created tables before confirmed login; existing InnoDB tables
need no schema migration for this feature.

### Group membership validity

| Value                                                            | Meaning                                                                                                                            |
| ---------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `GroupManager::addUserToGroup(..., ?DateTimeInterface $validTo)` | Null grants unlimited membership                                                                                                   |
| `group_activation_tokens.valid_for_days`                         | Null grants unlimited membership; positive values count 24-hour periods from activation                                            |
| Membership `valid_to`                                            | Compared with the current hour's start: within-hour expiry takes effect next hour; exact-hour expiry takes effect at that boundary |
| Activation-token `valid_from` / `valid_to`                       | Exact validity window, without hourly rounding                                                                                     |

### Authentication time limits

Bundled auth routes use Seablast's session. Email/social login stores a fresh token in
`$_SESSION['sbSessionToken']` and only its hash in `session_user`. Confirmed email login
renews the PHP session ID/cookie before consuming the token; other paths use the existing session.

| Limit                        | Duration                                                        | Renewal / validation                                                                                                                                                                   |
| ---------------------------- | --------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| PHP session cookie           | Default 3 hours (10,800 s), absolute from issue                 | `SB_SESSION_SET_COOKIE_PARAMS_LIFETIME`; ordinary requests reapply parameters without refreshing expiry; confirmed email login renews it                                               |
| Session authentication token | Nominal 1 day (86,400 s) inactivity; effectively under 25 hours | Hourly validation boundary; activity refreshes DB timestamp after more than 5 minutes (The unhashed token exists only in the PHP session, while its hash is stored in `session_user`.) |
| Remember Me                  | 30 days (2,592,000 s)                                           | Enabled HTTPS email/social login creates it; successful automatic login rotates it and restarts the period                                                                             |
| Login email token            | 15 minutes from creation                                        | Opening/reloading confirmation never extends expiry                                                                                                                                    |
| Login-email resend cooldown  | 120 seconds per address                                         | Suppress repeat sends; return the same generic confirmation as accepted requests                                                                                                       |

Core's `SB_SESSION_SET_COOKIE_LIFETIME` defaults to 48 hours and sets
`session.gc_maxlifetime` to twice that (96 hours). `SB_SESSION_SET_COOKIE_PARAMS_LIFETIME`
takes precedence for the browser cookie, so by default the cookie expires after 3 hours
even though the server may still have the session data.
Without that cookie, `isAuthenticated()` cannot recover the old session token.
`UserModel` can recover through valid `sbRememberMe`, create a new session token, and
redirect to the requested URL; `isAuthenticated()` itself does not. Otherwise log in again.
For link-only delivery, add per-IP and global limits at the app, proxy, or edge.
The bundled [code flow](#one-time-email-codes) adds these limits in the database.

### Cookies

Configure PHP session cookies before startup. `IdentityManager` separately receives
its path through `setCookiePath()` (see [Usage](#usage)); `session_set_cookie_params()`
alone does not configure Remember Me scope.
`sbRememberMe` is host-only, HttpOnly, Secure, and SameSite=Lax. Creation/reading require
HTTPS and `AuthConstant::FLAG_REMEMBER_ME_COOKIE` (`AuthApp:FLAG_REMEMBER_ME_COOKIE`,
enabled by default). Bundled models inject the flag; direct callers can use
`setRememberMeCookieEnabled(false)`.

### Routing

`/user` is the default route (which can be changed by `AuthConstant::USER_ROUTE`) to the user log-in/log-out page,
but if you want to customize it, configure path to your own template within your app's `conf/app.conf.php` like this:

```php
        //->setString(AuthConstant::USER_ROUTE, '/user') // can be changed
        ->setArrayArrayString(
            SeablastConstant::APP_MAPPING,
            '/user',
            [
                'template' => 'user', // your latte template including login-form.latte
                'model' => '\Seablast\Auth\UserModel',
            ]
        )
```

Email links carry the app-relative path/query in URL-encoded `returnUrl`. Successful
confirmation returns there; missing/invalid targets fall back to `USER_ROUTE`.
External return URLs are rejected.

Social login reloads the page or uses this configured success URL:

```php
        ->setString(AuthConstant::SOCIAL_LOGIN_SUCCESS_URL, '') // empty OR not set => just reload; otherwise go to the fully qualified URL of a social login success page
```

The default `/user` UI requires JavaScript globals `API_BASE` and `flags`, e.g.
`const API_BASE = ''; const flags = [];`. See [social login](#social-login) for its helper contract.

#### Sign in when not authenticated

If a visitor opens a protected route before signing in, Seablast return **401 Unauthorized** unless the route
named by `APP_MAPPING_401` is configured. E.g.

```php
// Use this template when authentication required instead of 401
->setString(
  SeablastConstant::APP_MAPPING_401,
  $SBConfig->getString(AuthConstant::USER_ROUTE) // '/user'
)
```

### Email login confirmation and account switching

GET inspects the email token without consuming it, updating `last_login`, or logging
in as its account. HEAD neither prepares nor confirms login. For a valid GET link:

```mermaid
flowchart TD
    Link["Valid email-link GET"] --> Same{"Already signed in as target?"}
    Code["Valid code POST in requesting session with CSRF"] --> Same
    Same -->|"Yes"| Return["303 to safe returnUrl; token untouched"]
    Same -->|"No"| Form["303 to session-bound confirmation URL; no email token in URL"]
    Form -->|"Cancel POST with CSRF"| Cancel["Discard this confirmation; 303 to user route"]
    Form -->|"Confirm POST with CSRF"| Check["Recheck session identity, token, and target"]
    Check -->|"Valid and transaction succeeds"| Login["Consume once; 303 to safe returnUrl"]
    Check -->|"Invalid or failure before commit"| Keep["Preserve original account"]
```

Confirmation works without JavaScript:

| Current identity       | Display / choices                                                                                                                                                     |
| ---------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Signed out             | Target email; **Přihlásit se** / **Zrušit**                                                                                                                           |
| Account A, link for B  | **Přepnutí účtu**, both emails; **Přepnout na <bob@example.com>** / **Zůstat přihlášen jako <alice@example.com>**; use the email for each account, never guess a name |
| Already target account | Direct safe redirect; no confirmation or token consumption                                                                                                            |

Cancel/Stay signed in changes neither account nor email token and returns to
`USER_ROUTE` (normally `/user`). Confirming renews the PHP session ID before consumption;
one InnoDB transaction consumes the token, updates `last_login`, creates auth records,
and deletes this browser's old session/Remember Me tokens. Other devices stay signed in.
Publish replacement tokens only after commit; new Remember Me still requires HTTPS/flag.
Success invalidates CSRF. Expired/used tokens or failures before commit preserve the account;
concurrent confirmations can succeed only once. Reopen the link if another tab changed identity.
Token-bearing requests skip automatic Remember Me recovery; ordinary requests retain it.

#### Confirmation state and privacy

- Random IDs isolate tabs and applications within the PHP session. Keep at most
  **10 pending confirmations per app/session** (a storage bound, not an auth limit).
  Access prunes expired records; adding the eleventh evicts the oldest. Eviction leaves
  the email token valid: reopen its link. Success clears all pending records for that app/session.
- Tokens expire **15 minutes after creation**, never after opening/reloading. A link
  opened at minute 14 has about one minute left; confirmation rechecks validity/target.
- Raw tokens remain in server session state, never model parameters/HTML. Responses
  use `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, and framing protection. Original email URLs still carry
  bearer tokens: protect infrastructure logs/diagnostics. GET-only scanners cannot
  consume tokens; scanners submitting forms with cookies/CSRF can.

#### Application template upgrade

**Update application `user-control.latte` overrides before deployment.** Inheritance
prefers them; missing confirmation branches do not fall back to the bundled page.
During confirmation, `showLogin = false`, `showLogout = false`, and `message` is empty:
an old bundled-template copy displays an empty login area (the layout/other custom
content may remain). Login/switching cannot finish; token expiry and current identity
remain unchanged. Already-target links still redirect without a form.

The bundled control includes overridable `login-confirmation.latte` and hides normal
email/social forms. Preserve existing controls in the `else` branch:

```latte
{if isset($showLoginConfirmation) && $showLoginConfirmation}
    {include 'inherite.latte', latte => 'login-confirmation.latte'}
{else}
    {* Keep the application's existing login controls here. *}
{/if}
```

Custom renderers must support `showLoginConfirmation`, `currentEmail`, `targetEmail`,
`loginConfirmationId`, `loginConfirmationUrl`, and framework-provided `csrfToken`.
POST `loginConfirmation`, `loginAction` (`confirm`/`cancel`), and `csrfToken` to
`loginConfirmationUrl`. The ID alone cannot authorize login: matching session and CSRF
are required. Turnstile protects email requests and code entry. Final confirmation uses CSRF.

For codes, include [login-code.latte](views/login-code.latte) whenever `loginCodeRequest` is present,
even when `showLogin` is false. See [user-control.latte](views/user-control.latte). Custom forms must
POST `loginCodeRequest`, `loginCode` and `csrfToken` to `loginCodeUrl`. Use a text field with
`autocomplete="one-time-code"` and preserve leading zeros. Accept `01234567` or `0123 4567`.

#### Direct token APIs

| `IdentityManager` method     | Contract                                                                                  |
| ---------------------------- | ----------------------------------------------------------------------------------------- |
| `getIdentityForEmailToken()` | Side-effect-free inspection: `userId`, `email`, `expiresAt` (Unix time), or null          |
| `loginWithEmailToken()`      | Consume/login, optionally check expected user ID; owns transaction, never nest in another |
| `isTokenValid()`             | Legacy compatibility: **consumes and logs in**, not inspection                            |

Direct callers enforce consent, CSRF, and PHP session ID renewal themselves.

### View

`UserModel` supplies `message`, `showLogin`, and `showLogout`; core supplies
`configuration` and `csrfToken`. The application template can include:

```latte
{include '../vendor/seablast/auth/views/user-control.latte'}
```

Bundled `user.latte` uses `inherite.latte`: use the full template, include the control,
or override individual parts. Follow the [confirmation upgrade](#application-template-upgrade).
In a custom template, keep `showLogin` for the overall login area, including social providers.
Show the email form only when `$showLogin && (new \Seablast\Auth\EmailLoginForm($configuration))->isAvailable()`.
Keep messages and logout controls outside that condition.
Shared browser assets such as `send-auth-token.js` belong in core's `assets/` under
the web-accessible `vendor/seablast` tree; host applications own web access rules.

#### Styling the bundled controls

Use the `sb-auth-` classes in your application's style sheet without overriding Latte templates.
The classes follow [BEM (Block, Element, Modifier)](https://en.bem.info/methodology/quick-start/).
Each component is a block. Append `__element` to target a control or `--modifier` to target a component state.

| Root class                   | Element suffixes                                                                                        |
| ---------------------------- | ------------------------------------------------------------------------------------------------------- |
| `sb-auth-user-control`       | `__login`, `__facebook`, `__google`                                                                     |
| `sb-auth-login-form`         | `__email-login`, `__form`, `__email`, `__captcha`, `__submit`, `__logout`, `__logout-link`, `__message` |
| `sb-auth-login-code`         | `__summary`, `__form`, `__label`, `__code`, `__captcha`, `__submit`                                     |
| `sb-auth-login-confirmation` | `__title`, `__message`, `__form`, `__confirm`, `__cancel`                                               |

The confirmation root also has `sb-auth-login-confirmation--switch-account` when switching accounts.
The social classes target the provider wrappers. Applications supply all styling.

```css
.sb-auth-login-form__form {
  display: grid;
  gap: 0.75rem;
}

.sb-auth-login-confirmation--switch-account .sb-auth-login-confirmation__title {
  font-weight: bold;
}
```

These classes are public API. Adding a class is a minor change. Renaming or removing one
requires a major release. Use the classes directly so markup changes can preserve your styles.

### MailOut::send() method is a generic mail sender built on top of Symfony Mailer

In order to send emails, the `SeablastConstant::USER_MAIL_ENABLED` flag MUST be activated.

```php
  // Usage:
  use Seablast\Auth\MailOut;

  /** @var \Seablast\Seablast\SeablastConfiguration $seablastConfiguration */
  $sendMail = new MailOut($seablastConfiguration);
  $sendMail->send(
    'user@example.com', // to
    'Login link', // subject
    "Open this URL: https://app.example.com/?token=XYZ", // textBody
    [
      'cc'   => ['cc1@example.com', 'cc2@example.com'], // optional
      'bcc'  => 'audit@example.com',                    // optional, can be string or array
      'html' => '<p>Open this URL: <a href="https://app.example.com/?token=XYZ">Login</a></p>', // optional
      // 'replyTo' => 'support@example.com',           // optional, default AuthConstant::REPLY_TO_MAIL_ADDRESS
      // 'from'    => 'custom-from@example.com',       // optional override of defaultFrom
      // 'priority'=> Email::PRIORITY_HIGH,            // optional (1..5), default normal
    ]
  );
```

#### Login/registration email content

Keep `%URL%` and optionally place `%CODE%` on its own line in both templates. Auth removes
that line for link-only delivery. If codes are enabled and the placeholder is absent, Auth
places the Czech instructions and grouped code immediately after the first `%URL%` in both plain text and HTML.

`UserModel` sends the login/registration email as `multipart/alternative`:

| Part       | Content                                                                                |
| ---------- | -------------------------------------------------------------------------------------- |
| Plain text | `TEXT_EMAIL_LOGIN` / `TEXT_EMAIL_REGISTRATION` with `%URL%` moved to its own line      |
| HTML       | The same text, escaped, with `%URL%` replaced by a button and a fallback link below it |

The HTML email shows the full clickable URL below the button and groups the selectable
code in a separate block. To customize the button for both login and registration,
set a contrasting color pair in the application's `conf/app.conf.php`:

```php
$SBConfig
    ->setString(AuthConstant::BUTTON_EMAIL_BACKGROUND_COLOR, '#164E63') // blue
    ->setString(AuthConstant::BUTTON_EMAIL_TEXT_COLOR, '#FFFFFF'); // white
```

Each color accepts `#RRGGBB`. Missing or invalid values fall back independently to
`#1a73e8` for the background and `#ffffff` for the text.

Deliverability settings (set them in the application's `conf/app.conf.php`):

```php
    $SBConfig
        ->setString(SeablastConstant::FROM_MAIL_ADDRESS, 'no-reply@example.com')
        ->setString(AuthConstant::FROM_MAIL_NAME, 'My App') // From: My App <no-reply@example.com>
        ->setString(AuthConstant::REPLY_TO_MAIL_ADDRESS, 'info@example.com') // a mailbox that someone reads
        ->setString(AuthConstant::SUBJECT_EMAIL_REGISTRATION, 'Confirm your registration at example.com')
        ->setString(AuthConstant::BUTTON_EMAIL_LOGIN, 'Log in') // default `Přihlásit se`
        ->setString(AuthConstant::BUTTON_EMAIL_REGISTRATION, 'Confirm registration'); // default `Potvrdit registraci`
```

`REPLY_TO_MAIL_ADDRESS` is the default Reply-To of every `MailOut::send()` call without the `replyTo` option.
Prefer a transactional subject (e.g. "Confirm registration") over a promotional one (e.g. "Join us").

#### Local login-email testing with Mailpit

Raw email tokens are absent from Tracy dumps and unrecoverable from DB hashes.
For local testing, capture the email with [Mailpit](https://mailpit.axllent.org/):
default SMTP port `1025`, UI [localhost:8025](http://localhost:8025/).

For local development without Turnstile, omit all three Turnstile settings.
Use this example in your application's `conf/app.conf.local.php`.

```php
<?php

use Seablast\Auth\AuthConstant;
use Seablast\Seablast\SeablastConfiguration;
use Seablast\Seablast\SeablastConstant;

return static function (SeablastConfiguration $SBConfig): void {
    $SBConfig->flag
        ->activate(AuthConstant::FLAG_USE_EMAIL_LOGIN)
        ->activate(SeablastConstant::ADMIN_MAIL_ENABLED)
        ->activate(SeablastConstant::USER_MAIL_ENABLED);
    $SBConfig
        ->setString(SeablastConstant::FROM_MAIL_ADDRESS, 'no-reply@my-app.local')
        ->setString(SeablastConstant::ADMIN_MAIL_ADDRESS, 'no-reply@my-app.local')
        ->setString(AuthConstant::SUBJECT_EMAIL_LOGIN, 'Sign in to your account')
        ->setString(AuthConstant::TEXT_EMAIL_LOGIN, 'Use this link to sign in: %URL%')
        ->setString(AuthConstant::SUBJECT_EMAIL_REGISTRATION, 'Confirm your registration')
        ->setString(AuthConstant::TEXT_EMAIL_REGISTRATION, 'Use this link to confirm your registration: %URL%')
        ->setInt(SeablastConstant::SB_SMTP_PORT, 1025);
};
```

SMTP defaults to `localhost`. Start Mailpit, request an email, and follow its captured
link in the UI. Keep this configuration local, never in production.

## Cloudflare Turnstile

> [!WARNING]
> **Enabling email login with all three Turnstile settings absent or blank allows unprotected requests
> on any host.** There is no automatic localhost check. Use this only for local development or when
> your application already protects the POST endpoint against automated submissions.

To enable Cloudflare Managed Turnstile, import `Seablast\Auth\AuthConstant` and add the following
to the application's private configuration alongside the [mail settings](#minimal-configuration).

```php
$SBConfig->flag->activate(AuthConstant::FLAG_USE_EMAIL_LOGIN);
$SBConfig
    ->setString(AuthConstant::CLOUDFLARE_TURNSTILE_SITE_KEY, 'YOUR_PUBLIC_SITE_KEY')
    ->setString(AuthConstant::CLOUDFLARE_TURNSTILE_SECRET_KEY, 'YOUR_PRIVATE_SECRET_KEY')
    ->setString(AuthConstant::CLOUDFLARE_TURNSTILE_HOSTNAMES, 'example.com,www.example.com');
```

| Boundary     | Contract                                                                                                                                                                                                |
| ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Enablement   | With email login enabled, setting any Turnstile value requires both keys and at least one hostname. Whitespace around values is ignored.                                                                |
| Incomplete   | Hide the form, reject new link requests and log a Tracy warning without configuration values.                                                                                                           |
| Hostnames    | Exact frontend names, no schemes/ports/paths; configure Cloudflare allowed domains too; enabled + empty list rejects all                                                                                |
| Verification | Require CSRF, boolean success, allowed hostname and the matching action before issuing email or checking a code. Network failures reject.                                                               |
| Scope        | Use `login_email` for email requests and a fresh `login_code` challenge for each code submission. Confirmation, Remember Me, social login and direct `IdentityManager::login()` stay outside this gate. |

Use deployment-specific hosts; production must exclude localhost/127.0.0.1. The public
site key belongs to the app, not library defaults. Keep secrets out of source control, HTML, and logs.

When Turnstile is configured, custom forms must load `https://challenges.cloudflare.com/turnstile/v0/api.js`, include
`<div class="cf-turnstile" data-sitekey="YOUR_PUBLIC_SITE_KEY" data-action="login_email"></div>`
inside the form and submit `cf-turnstile-response` along with email and CSRF to `UserModel`.
Use a separate widget with `data-action="login_code"` inside the code form and load the script once.
Custom handlers must apply equivalent verification before their own side effects.
If CSP is enabled, allow `https://challenges.cloudflare.com` in `script-src` and `frame-src`.
The bundled native form reloads after submission; custom Ajax forms must reset their
widget after each attempt, since tokens are single-use and expire after five minutes.

Before production rollout, test one real successful submission on an allowed hostname,
then replay the same token and confirm no second email or registration occurs.
See [Cloudflare validation documentation](https://developers.cloudflare.com/turnstile/get-started/server-side-validation/).

Tracy DEBUG records use `Turnstile verification rejected:` and distinguish missing/invalid
input, empty allowlist, HTTP status, invalid JSON, recognized Cloudflare rejection codes,
action/hostname mismatch, and transport errors. Check the configured logger destination
(`debug.log` with Tracy's file logger); tokens, secrets, raw responses, and exception messages are excluded.

## Testing

See [commands](AGENTS.md#commands), [isolated database setup](AGENTS.md#local-setup), and
[focused regressions](AGENTS.md#validation). Coverage includes token creation/single use,
invalid emails, SQL injection, confirmation, transactions/concurrency, groups, and providers.

## TODO

- 251227, success email token login/logout page
- 251227, define also (social login) logout page
- 260707, before this update, social login didn't set users.last_login , so these accounts were protected before deletion by "remove never-logged-in users older than 15 minute" because the session_user is not pruned, yet. Sometimes after this update, start to carefully prune also the session_user table.
  - 260920, IdentityManager::createSessionId() creates two rows (session and RememberMe) with updated timestamp
    - so without way to say how long it's valid or to what it belongs, so no way to prune it
    - maybe prune after the longest period passed?
