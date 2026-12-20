# Seablast Auth - Maintainer rules and validation

## Project

Maintain `seablast/auth`: passwordless email login, sessions/Remember Me, RBAC/groups,
and optional Google/Facebook login. [README.md](README.md) owns public contracts;
this file owns maintenance rules and validation.

| Class (linked to source)                                                       | Responsibility                                |
| ------------------------------------------------------------------------------ | --------------------------------------------- |
| [Seablast\Auth\EmailLoginForm](src/EmailLoginForm.php)                         | Email form and POST availability              |
| [Seablast\Auth\GroupManager](src/GroupManager.php)                             | Memberships and activation tokens             |
| [Seablast\Auth\IdentityManager](src/IdentityManager.php)                       | Email/session/Remember Me tokens and identity |
| [Seablast\Auth\LoginEmailRenderer](src/LoginEmailRenderer.php)                 | Login email plain-text and HTML parts         |
| [Seablast\Auth\MailOut](src/MailOut.php)                                       | Symfony Mailer using SeablastConfiguration    |
| [Seablast\Auth\Models\ApiSocialLoginModel](src/Models/ApiSocialLoginModel.php) | `/api/social-login`                           |
| [Seablast\Auth\EmailCodeRequests](src/EmailCodeRequests.php)                   | Code issuance, rate limits and proof checks   |
| [Seablast\Auth\TurnstileVerifier](src/TurnstileVerifier.php)                   | Email request and code submission gates       |
| [Seablast\Auth\UserModel](src/UserModel.php)                                   | `/user` login, confirmation, logout           |

Supporting files: [composer.json](composer.json) defines PHP compatibility and PSR-4;
[conf/app.conf.php](conf/app.conf.php) registers bundled routes/flags;
[conf/db/migrations/](conf/db/migrations/) defines the consumer auth/group schema;
[views/](views/) contains overridable login/confirmation/provider templates.
See [Validation](#validation) for unit, template, DB, and concurrency tests.

## Change Rules

- Inspect `git status`; preserve unrelated changes. Prefer small compatible edits;
  retain PHP `>=7.2 <8.6` and dependency ranges in `composer.json`.
- Preserve comments; remove only solved TODOs, or rewrite stale comments in accurate English.
- Sort PHP imports, properties, and methods ignoring case; keep PHP lines within 120
  characters. PHPCS runs in CI.
- Append English present-tense, verb-led `CHANGELOG.md` entries for changes; update
  canonical README contracts and this file when setup/commands/conventions change.
- Treat all authentication paths as security-sensitive; preserve the invariants below.

## Commands

Run these commands directly in PowerShell from the repository root.

```powershell
$env:COMPOSER_CACHE_DIR = "$PWD\.composer-cache"
php "C:\ProgramData\ComposerSetup\bin\composer.phar" install
php vendor/bin/phpunit --do-not-cache-result
php -l src/IdentityManager.php
php blast.php phpstan
php blast.php phpstan-remove
```

Run PHPStan setup/check before cleanup. Do not modify Composer or run `self-update`.
For the full development workflow, run `php blast.php`. It checks the environment,
runs Composer **update**, migrates `testing`, runs PHPUnit, then migrates `development`
after the tests pass. Verify both database targets before running it. If
`conf/phinx.local.php` is missing, Blast copies the dist template and exits for configuration.

## Local Setup

- Configure a working MySQL `testing` database in private, uncommitted
  `conf/phinx.local.php`; never point it at production.
- Auth tables require [InnoDB](README.md#database) for foreign keys and transactions.
- Transaction tests create/drop randomly prefixed isolated auth tables; require
  CREATE/ALTER/DROP plus data access. Concurrency uses two PHP CLI processes via
  `proc_open()` and skips when unavailable.
- Do not inspect/lint/recurse into `.tmp`, `vendor`, or build artifacts unless required.

## Security Expectations

- Escape/parameterize SQL inputs; prefer prepared statements for larger refactors.
  Keep `random_bytes()` tokens and never log raw login/email/OAuth/session/Remember Me tokens.
- Preserve HTTPS-only, HttpOnly [Remember Me cookies](README.md#cookies) and
  `AuthConstant::FLAG_REMEMBER_ME_COOKIE` gating in bundled models.
- Gate new email requests and the form with `EmailLoginForm::isAvailable()`. Keep
  `FLAG_USE_EMAIL_LOGIN` off by default and reject partial Turnstile configuration.
- Email GET/HEAD never consumes tokens. Require session-bound CSRF POST confirmation;
  never return raw email tokens in model parameters (framework diagnostics may expose them).
- Keep [email codes](README.md#one-time-email-codes) bound to the requesting session. Keep keys
  outside configuration dumps and plaintext codes out of session, database, URLs and logs.
  Lock the shared email request by primary key for both code and link consumption.
- Keep token consumption/browser-token replacement in one transaction; publish
  session/cookies only after commit. Preserve session renewal, failure isolation,
  and other-device sessions in the [confirmation contract](README.md#email-login-confirmation-and-account-switching).
- Keep the [mandatory template upgrade](README.md#application-template-upgrade) explicit;
  library upgrades cannot repair an application's override.
- Validate provider audience/client ID, issuer, email, and expiration where available.
  Preserve the [Turnstile gate's scope and failure behavior](README.md#cloudflare-turnstile).

## Validation

| Change                     | Regression entry points in `tests/`                               |
| -------------------------- | ----------------------------------------------------------------- |
| Token/session/Remember Me  | `IdentityManagerTest.php`, `UserModelTest.php`                    |
| Confirmation and atomicity | `EmailLoginConfirmationTest.php`, `EmailTokenTransactionTest.php` |
| Membership validity        | `GroupManagerTest.php`                                            |
| Turnstile gate/templates   | `TurnstileVerifierTest.php`, `TurnstileFormTest.php`              |
| Social providers           | `SocialLoginGoogleTest.php`, `SocialLoginFacebookTest.php`        |
| Login email content        | `LoginEmailRendererTest.php`                                      |
| Email codes and limits     | `EmailLoginCodeTest.php`, `EmailTokenTransactionTest.php`         |

For docs-only edits, review the diff and links/anchors, render Mermaid where present,
and run `git diff --check`. Report actual checks and skipped/blocking validation.
