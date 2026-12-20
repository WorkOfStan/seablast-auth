# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### `Added` for new features

### `Changed` for changes in existing functionality

### `Deprecated` for soon-to-be removed features

### `Removed` for now removed features

### `Fixed` for any bugfixes

### `Security` in case of vulnerabilities

## [0.4.1] - 2026-12-20

style: Add documented BEM classes for styling bundled controls

### Added

- Add documented BEM classes prefixed with `sb-auth-` for styling the bundled login, code, logout, social login and confirmation controls.

### Removed

- Remove `test.sh` in favor of `php blast.php`, which also migrates the development database after tests pass.

## [0.4.0] - 2026-12-19

feat!: Disable email login and registration requests by default

### Added

- Add optional eight-digit email codes for signing in from the requesting browser while reading mail on another device.

### Changed

- Require `AuthConstant::FLAG_USE_EMAIL_LOGIN` to display the bundled email form and accept requests for new links in `UserModel`, even when Turnstile is already configured.
- Simplify the group membership lookup using the foreign key and preserve membership expiration checks.
- Define all six email code rate limits in `conf/app.conf.php` so applications can inspect and override the defaults.
- Bump the default FACEBOOK_API_VERSION from v21.0 to the latest v27.0
- Redesign login and registration emails with a responsive layout, a prominent code and configurable button colors.

### Fixed

- Report missing social login scripts through ErrorLogger after retry exhaustion and reset the retry counter on success.

### Security

- Hide the email form and reject direct requests for new links when Turnstile configuration is incomplete.
- Bind codes to the requesting session, limit requests and failed attempts, and consume the code and link together on confirmation.

## [0.3.1] - 2026-12-13

feat: add option to limit new accounts to list of domains

### Added

- Limit new accounts to configured email domains across email, Google, and Facebook login.

### Changed

- Fetch a single bound column when checking for existing users and recent login email requests. Document the SQL and parameters callers must supply to the existence check.
- Enable the bundled identity manager by default so Seablast checks authentication on requests that need a session, including public routes with the default session policy.
- Document the minimal application configuration for passwordless email login and registration.
- Update blast.php to the current version.
- Document the configuration value type for every public constant in `AuthConstant`.

### Fixed

- Record successful social sign-in only when its session records commit.
- Remove double nav.latte in user.latte
- Keep logout in one language to remove Seablast I18n dependency
- Show the email registration domain warning after a rejected Google or Facebook sign-in.

### Security

- Add the CSP nonce to the Turnstile script tag when the template receives one.

## [0.3.0] - 2026-12-05

feat(user-control.latte)!: Require explicit email-login confirmation

### Added

- Add a session-bound confirmation template and a side-effect-free email-token identity lookup.
- Add `AuthConstant::REPLY_TO_MAIL_ADDRESS` as the default Reply-To of `MailOut::send()`.
- Add `AuthConstant::BUTTON_EMAIL_LOGIN` and `AuthConstant::BUTTON_EMAIL_REGISTRATION` labels with Czech defaults.

### Changed

- Sort PHP imports, constants, properties, and methods alphabetically without changing their implementation.
- feat!: **BREAKING CHANGE** Require explicit email-login confirmation and offer account switching while preserving the current account on failure. Custom `user-control.latte` which remains without update, prevents an email link login.
- Document the ten-confirmation session limit, original fifteen-minute token lifetime, and InnoDB requirements.
- Clarify that outdated application login templates block email confirmation and require an explicit template update.
- Condense authentication documentation with contract tables and an email-confirmation flowchart, clarify cookie scope and template upgrades, and organize maintainer validation.
- Replace the maintainer file tree with linked fully qualified class names and responsibilities.
- Clarify the README introduction with passwordless email login, role-based authorization, and supporting authentication features.
- Send login/registration emails as multipart/alternative with an HTML button, and keep the URL on its own line in the plain-text part to improve deliverability.
- Move social login setup to the start of Usage and link to it from the introduction.
- Show the current account’s email on the button for staying signed in during account switching.

### Removed

- chore: remove blast.sh in favour of blast.php (v0.2.21)

### Fixed

- Narrow the email-login confirmation ID to a string before passing it to confirmation cleanup methods.
- Use consistent line breaks when placing the URL on its own line in plain-text login and registration emails.

### Security

- Consume email tokens only after CSRF-protected confirmation in the bundled model and serialize consumption in InnoDB.
- Replace browser authentication tokens transactionally and renew the PHP session ID on confirmed email login.
- Bind runtime values in identity and group queries using MySQLi prepared statements.

## [0.2.3] - 2026-09-27

feat: Add optional Cloudflare Turnstile verification before sending email

### Added

- Add optional Cloudflare Turnstile verification before registration and login email requests.
- Add safe DEBUG diagnostics for rejected Turnstile verification without logging secrets or tokens.

## [0.2.2] - 2026-09-20

feat: Redirect successful Remember Me logins to the originally requested URL.

### Changed

- ci(blast.sh): bump to 0.2.18
- Redirect successful Remember Me logins to the originally requested URL.
- docs: Document authentication session, Remember Me, and login-email resend time limits.

### Security

- Temporarily allow `GHSA-vjqc-q4mp-2rvf` / `CVE-2026-79752` for `cakephp/database` to retain PHP 7.2 and 7.3 compatibility.
  - The vulnerability affects several `FunctionsBuilder` methods when user-controlled values are passed to SQL function parameters.
  - This exception should be removed once CakePHP provides a patched release compatible with PHP 7.2 and 7.3, or when PHP is upgraded to a version supported by the currently patched CakePHP releases.

## [0.2.1] - 2026-09-13

fix!: Enforce `NOT NULL` for required database columns

### Changed

- allow protected scope to `$configuration`, `$superglobals` and `getCurrentReturnUrl()` in UserModel, so that a child class (in an app) can access it

### Fixed

- fix!: Enforce `NOT NULL` for required authentication and group database columns across supported Phinx versions. (Required `NOT NULL` constraints cannot be safely reverted because prior nullability depends on the Phinx version.)
- Validate email option types before passing them to string-only validators.

## [0.2.0] - 2026-08-23

feat!: return email-token to login to the originally requested URL

### Added

- Return email-token to login to the originally requested same-app URL.
- Document Mailpit-based local login-email testing.
- Support optional hourly-rounded group membership expiration and token-defined membership durations.

### Fixed

- Validate migration table-affix and Facebook app ID value types before string use.
- Log redacted Facebook error details when debug-token validation requests fail.

### Security

- Remove debug output that exposed email login URLs and plaintext login email bodies.
- Store email, session, and Remember Me tokens as SHA-256 hashes in the database.
- Add `SameSite=Lax` to the Remember Me cookie.
- Validate database table prefixes before interpolating them into auth SQL identifiers.
- Validate Facebook access tokens with `debug_token` before trusting Facebook email payloads.
- feat!: requires `FACEBOOK_APP_SECRET` along `FACEBOOK_APP_ID` to enable Facebook social login
- Avoid logging social-login exception messages that can include token-bearing request URLs.
- Require Google tokeninfo payloads to include expiration and verified-email fields.
- Add unique database indices for auth token columns and migrate existing token rows to hashes.
- Throttle repeated login email requests for the same address.

## [0.1.10] - 2026-07-08

fix: mark social-logins with `last_login`

### Removed

- Remove the `.htaccess` directory-listing protection (`Options -Indexes`); host projects should configure this themselves.

### Fixed

- Mark trusted-email logins with `last_login` so social-login users are not pruned as never logged in.

## [0.1.9] - 2026-07-07

feat: use cryptographically secure random bytes for session tokens

### Added

- `AGENTS.md` with project, command, testing, and security guidance for coding agents.
- `IdentityManager::setRememberMeCookieEnabled()` to let bundled models and direct users disable Remember Me cookie creation and reads.
- PHPUnit coverage for Google social-login tokeninfo validation without network or database access.

### Changed

- Updated readme and Composer description wording for current APIs and PHP support.
- Updated `blast.sh` from Seablast v0.2.11 to v0.2.17.3 helper wording and conditional PHPStan PHPUnit plugin installation.
- Adjusted GitHub workflow permissions comments for pull-request comments.
- Replaced session `uniqid()` values with random tokens from the existing token generator.
- `SocialLoginGoogle` accepts an optional Guzzle client for isolated testing.
- Update session access timestamp writes to run only after five minutes of inactivity.

### Fixed

- Escape email and token values in IdentityManager login, token validation, session deletion, and user lookup paths.
- Write queries in IdentityManager now throw `DbmsException` on database errors.
- `AuthConstant::FLAG_REMEMBER_ME_COOKIE` now controls Remember Me cookie creation as well as reading in bundled models.
- Google tokeninfo validation now handles missing or malformed `aud`, `iss`, `email`, and `exp` fields safely.
- Group activation token lookup is explicitly case-insensitive and limited to one matching token.
- Readme `MailOut` usage now matches the `MailOut(SeablastConfiguration $configuration)` constructor.
- Remove never-logged-in users older than 15 minutes before creating or reusing login users.
- Set the query-log user immediately after resolving `user_id`, before refreshing `session_user.updated`

### Security

- Make logout to use deleteSessionToken method
- Social-login failure logging no longer records raw OAuth or ID tokens.
- Session tokens now use cryptographically secure random bytes instead of `uniqid()`.
- Google social-login validation checks audience, issuer, email format, and expiration when present.

## [0.1.8] - 2025-12-27

feat: add PHP/8.5 support

## [0.1.7] - 2025-12-07

fix: initiate `id` for tables explicitly as UNSIGNED

### Added

- MailOut method to send emails (Sending of emails to users MUST be activated, so that `$this->configuration->flag->status(SeablastConstant::USER_MAIL_ENABLED)` is true.) - logged with `ILogger::INFO` level.
- `AuthConstant::FROM_MAIL_NAME` to use not just email address but also its name
- AuthConstant::FACEBOOK_API_VERSION is 'v21.0' by default, but may be configured by the app
- if AuthConstant::SOCIAL_LOGIN_SUCCESS_URL is set and not empty, then there will be a social login success page

### Changed

- login-social-common-script.latte is invoking errorLogger as argument for `window.sendAuthToken(token, apiRoute, errorLogger);` - expect seablast 0.2.13 with seablast-bridge.js to link ES modules

### Fixed

- initiate `id` for tables as UNSIGNED (not left as default, which is SIGNED)

## [0.1.6] - 2025-08-03

fix: injecting Cookie path vs Remember Me cookie conflicts

### Changed

- package limited to the tested PHP versions, i.e. "php": ">=7.2 <8.5"
- logs error if sbRememberMe cookie could not be set
- instead of the deprecated `dbms()` used `$this->user = new IdentityManager($this->configuration->mysqli());`

### Fixed

- allow injecting Cookie path `$this->identity->setCookiePath($this->getAppPath());`

## [0.1.5] - 2025-07-09

feat: ApiSocialLoginModel and related views

### Added

- ApiSocialLoginModel and related views
- route to the default user.latte

### Changed

- GitHub Actions version bump
- PHPUnit test folder renamed Test -> tests

### Fixed

- .htaccess in Apache2.4 syntax

### Security

- sbRememberMe cookie created/read only if the web is accessed over HTTPS and if allowed by `AuthApp:FLAG_REMEMBER_ME_COOKIE` (allowed by default).

## [0.1.4] - 2025-03-09

chore: PHP/8.4 support

### Changed

- GitHub Actions version bump

### Fixed

- PHP/8.4 support
- For a foreign key referencing a table ID, the referencing column must be of the same type—namely, an unsigned integer.

## [0.1.3] - 2025-02-01

feat!: Migration renamed to DefaultUserRoles as it concerns Roles, not Groups

### Added

- UserModel exception hints on POST API call requiring authentication

### Changed

- GitHub Action polish-the-code.yml replaces linter.yml, php-composer-dependecies.yml, prettier-fix.yml and phpcbf.yml
- **BREAKING CHANGE** migration renamed to DefaultUserRoles as it concerns Roles, not Groups

## [0.1.2] - 2024-12-20

feat: Immediate IdentityManager::loginWithTrustedEmail() for social login plugins. User route configurable.

### Added

- Prettier-fix.
- UserException to identify user runtime exceptions.
- Immediate IdentityManager::loginWithTrustedEmail() for social login plugins.
- AuthConstant::USER_ROUTE , i.e. the route to the user log-in/log-out page is '/user' by default.

## [0.1.1] - 2024-06-03

fix: Transport DSN

### Fixed

- Transport DSN

## [0.1] - 2024-06-01

feat: IdentityManager and GroupManager

### Added

- class IdentityManager manages user authentication and session handling. Uses MySQLi for database access. The connection is `SeablastSetup::getConfiguration()->dbms();` from a Seablast expected [Phinx configuration](https://book.cakephp.org/phinx/0/en/configuration.html).
- class GroupManager to manipulate groups, to which a user may belong to.
- class UserModel to take care of the login/logout sequence.
- view login-form.latte as UI.

### Security

- PHPUnit tests for invalid emails and SQL injections attempts. Also tested automatically on GitHub.

[Unreleased]: https://github.com/WorkOfStan/seablast-auth/compare/v0.4.1...HEAD
[0.4.1]: https://github.com/WorkOfStan/seablast-auth/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/WorkOfStan/seablast-auth/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/WorkOfStan/seablast-auth/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/WorkOfStan/seablast-auth/compare/v0.2.3...v0.3.0
[0.2.3]: https://github.com/WorkOfStan/seablast-auth/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/WorkOfStan/seablast-auth/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/WorkOfStan/seablast-auth/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/WorkOfStan/seablast-auth/compare/v0.1.10...v0.2.0
[0.1.10]: https://github.com/WorkOfStan/seablast-auth/compare/v0.1.9...v0.1.10
[0.1.9]: https://github.com/WorkOfStan/seablast-auth/compare/v0.1.8...v0.1.9
[0.1.8]: https://github.com/WorkOfStan/seablast-auth/compare/v0.1.7...v0.1.8
[0.1.7]: https://github.com/WorkOfStan/seablast-auth/compare/v0.1.6...v0.1.7
[0.1.6]: https://github.com/WorkOfStan/seablast-auth/compare/v0.1.5...v0.1.6
[0.1.5]: https://github.com/WorkOfStan/seablast-auth/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/WorkOfStan/seablast-auth/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/WorkOfStan/seablast-auth/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/WorkOfStan/seablast-auth/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/WorkOfStan/seablast-auth/compare/v0.1...v0.1.1
[0.1]: https://github.com/WorkOfStan/seablast-auth/releases/tag/v0.1
