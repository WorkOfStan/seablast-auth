<?php

declare(strict_types=1);

namespace Seablast\Auth;

use Seablast\Auth\AuthConstant;
use Seablast\Auth\Exceptions\RegistrationDomainDeniedException;
use Seablast\Seablast\SeablastConfiguration;
use Seablast\Seablast\SeablastConstant;
use Seablast\Seablast\SeablastModelInterface;
use Seablast\Seablast\Superglobals;
use stdClass;
use Symfony\Component\Security\Csrf\CsrfToken;
use Symfony\Component\Security\Csrf\CsrfTokenManager;
use Tracy\Debugger;
use Tracy\ILogger;
use Webmozart\Assert\Assert;

/**
 * 0) Handle email-link confirmation before the ordinary authenticated page or logout.
 * A) If model is invoked with a token as GET parameter, then
 *     a) if token is valid, prepare confirmation without consuming it
 *     b) if token is invalid, show login form
 * B) auto relogin if remember me cookie fits database
 * C) When enabled, accept email & valid CSRF token by POST and check configured Turnstile before sending a link.
 *    Registration & re-login may get different wording
 *    The email token is inspected in step A), and consumed only by a CSRF-protected confirmation POST.
 * D) Show login form to be processed in C)
 */
class UserModel implements SeablastModelInterface
{
    use \Nette\SmartObject;

    private const CONFIRMATION_LIMIT = 10;
    private const CONFIRMATION_PARAMETER = 'loginConfirmation';
    private const RETURN_URL_PARAMETER = 'returnUrl';
    private const TOKEN_PARAMETER = 'token';

    /** @var SeablastConfiguration */
    protected $configuration;
    /** @var Superglobals */
    protected $superglobals;
    /** @var TurnstileVerifier|null */
    private $turnstileVerifier;
    /** @var IdentityManager */
    private $user;
    /** @var string Route to the user log-in/log-out page */
    private $userRoute;

    /**
     *
     * @param SeablastConfiguration $configuration
     * @param Superglobals $superglobals
     * The optional verifier overrides the instance used by knowledge() for email-login verification.
     * No bundled caller passes this argument; TurnstileFormTest injects a mock into the property via reflection.
     * Consumers can inject a verifier with a custom HTTP client; null creates one from the configuration.
     *
     * @param TurnstileVerifier|null $turnstileVerifier Optional verifier override.
     */
    public function __construct(
        SeablastConfiguration $configuration,
        Superglobals $superglobals,
        ?TurnstileVerifier $turnstileVerifier = null
    ) {
        $this->turnstileVerifier = $turnstileVerifier;
        $this->configuration = $configuration;
        $this->superglobals = $superglobals;
        $this->userRoute = $this->configuration->getString(AuthConstant::USER_ROUTE);
        $this->user = new IdentityManager($this->configuration->mysqli());
        $this->user->setTablePrefix($this->configuration->dbmsTablePrefix());
        $this->user->setCookiePath(
            $this->configuration->getString(SeablastConstant::SB_SESSION_SET_COOKIE_PARAMS_PATH)
        );
        if ($this->configuration->exists(AuthConstant::REGISTRATION_ALLOWED_EMAIL_DOMAINS)) {
            $this->user->setRegistrationAllowedEmailDomains(
                $this->configuration->getArrayString(AuthConstant::REGISTRATION_ALLOWED_EMAIL_DOMAINS)
            );
        }
        $this->user->setRememberMeCookieEnabled(
            $this->configuration->flag->status(AuthConstant::FLAG_REMEMBER_ME_COOKIE)
        );
    }

    /**
     * Exchanges an email-link token for a session-bound confirmation URL without consuming it.
     */
    private function beginLoginConfirmation(bool $authenticated): stdClass
    {
        $token = $this->superglobals->get[self::TOKEN_PARAMETER];
        $identity = is_string($token) && $token !== '' ? $this->user->getIdentityForEmailToken($token) : null;
        if ($identity === null) {
            return $this->loginError($authenticated);
        }
        $redirectUrl = $this->getPostLoginRedirectUrl();
        if ($authenticated && $this->user->getUserId() === $identity['userId']) {
            return (object) ['redirectionUrl' => $redirectUrl, 'httpCode' => 303];
        }
        $confirmations = $this->getLoginConfirmations();
        while (count($confirmations) >= self::CONFIRMATION_LIMIT) {
            array_shift($confirmations);
        }
        $id = bin2hex(random_bytes(16));
        $confirmations[$id] = [
            'token' => $token,
            'userId' => $identity['userId'],
            'email' => $identity['email'],
            'expiresAt' => $identity['expiresAt'],
            'sourceUserId' => $authenticated ? $this->user->getUserId() : null,
            'redirectUrl' => $redirectUrl,
        ];
        $_SESSION[$this->getConfirmationSessionKey()] = $confirmations;
        return (object) [
            'redirectionUrl' => $this->getAbsoluteUserUrl() . '?' . self::CONFIRMATION_PARAMETER . '=' . $id,
            'httpCode' => 303,
        ];
    }

    /**
     * Builds an email login URL carrying a safe, app-relative return target.
     *
     * @param string $token
     * @return string
     */
    private function buildLoginUrl(string $token): string
    {
        $query = [
            self::TOKEN_PARAMETER => $token,
            self::RETURN_URL_PARAMETER => $this->getCurrentReturnUrl(),
        ];
        return $this->getAbsoluteUserUrl() . '?' . http_build_query($query, '', '&', PHP_QUERY_RFC3986);
    }

    /**
     * Discards one confirmation without touching its email token or other tabs.
     */
    private function discardLoginConfirmation(string $id): void
    {
        $confirmations = $this->getLoginConfirmations();
        unset($confirmations[$id]);
        $_SESSION[$this->getConfirmationSessionKey()] = $confirmations;
    }

    /**
     * Returns the absolute user URL, optionally with the conventional trailing slash used by login links.
     *
     * @param bool $trailingSlash
     * @return string
     */
    private function getAbsoluteUserUrl(bool $trailingSlash = true): string
    {
        $userUrl = rtrim($this->configuration->getString(SeablastConstant::SB_APP_ROOT_ABSOLUTE_URL), '/')
            . $this->getUserRoute();
        return $trailingSlash && $this->getUserRoute() !== '/' ? $userUrl . '/' : $userUrl;
    }

    /**
     * Separates confirmation state between applications sharing a PHP session.
     */
    private function getConfirmationSessionKey(): string
    {
        return 'sbAuthConfirmations:' . hash('sha256', $this->getAbsoluteUserUrl(false));
    }

    /**
     * Derives an app-relative return target from the current request URI.
     * It's protected so that it can be used by child class in an app.
     *
     * @return string
     */
    protected function getCurrentReturnUrl(): string
    {
        $requestUri = $this->superglobals->server['REQUEST_URI'] ?? null;
        if (!is_string($requestUri)) {
            return $this->getUserRoute();
        }
        $requestParts = parse_url($requestUri);
        if (
            $requestParts === false ||
            isset($requestParts['scheme']) ||
            isset($requestParts['host']) ||
            isset($requestParts['user']) ||
            isset($requestParts['pass']) ||
            !isset($requestParts['path'])
        ) {
            return $this->getUserRoute();
        }

        $appRootUrl = $this->configuration->getString(SeablastConstant::SB_APP_ROOT_ABSOLUTE_URL);
        $appRootPath = parse_url($appRootUrl, PHP_URL_PATH);
        if ($appRootPath === false) {
            return $this->getUserRoute();
        }
        $appRootPath = rtrim($appRootPath ?? '', '/');
        $requestPath = $requestParts['path'];
        if ($appRootPath !== '') {
            if ($requestPath === $appRootPath) {
                $requestPath = '/';
            } elseif (strpos($requestPath, $appRootPath . '/') === 0) {
                $requestPath = substr($requestPath, strlen($appRootPath));
            } else {
                return $this->getUserRoute();
            }
        }

        $returnUrl = $requestPath;
        if (isset($requestParts['query'])) {
            $returnUrl .= '?' . $requestParts['query'];
        }
        $safeReturnUrl = $this->sanitizeReturnUrl($returnUrl);
        if ($safeReturnUrl === null) {
            return $this->getUserRoute();
        }
        if ($this->getUserRoute() !== '/' && $safeReturnUrl === $this->getUserRoute() . '/') {
            return $this->getUserRoute();
        }
        return $safeReturnUrl;
    }

    /**
     * Returns live confirmations in insertion order; expiry is the original token expiry.
     *
     * @return array<string, array{
     *     token: string, userId: int, email: string, expiresAt: int, sourceUserId: int|null, redirectUrl: string
     * }>
     */
    private function getLoginConfirmations(): array
    {
        $key = $this->getConfirmationSessionKey();
        /** @var array<string, array{
         *     token: string, userId: int, email: string, expiresAt: int, sourceUserId: int|null, redirectUrl: string
         * }> $confirmations
         */
        $confirmations = $_SESSION[$key] ?? [];
        foreach ($confirmations as $id => $confirmation) {
            if ($confirmation['expiresAt'] <= time()) {
                unset($confirmations[$id]);
            }
        }
        $_SESSION[$key] = $confirmations;
        return $confirmations;
    }

    /**
     * Returns the safe absolute URL to visit after a successful email-token login.
     *
     * @return string
     */
    private function getPostLoginRedirectUrl(): string
    {
        $returnUrl = $this->superglobals->get[self::RETURN_URL_PARAMETER] ?? null;
        if (!is_string($returnUrl)) {
            return $this->getAbsoluteUserUrl(false);
        }
        $safeReturnUrl = $this->sanitizeReturnUrl($returnUrl);
        if ($safeReturnUrl === null) {
            return $this->getAbsoluteUserUrl(false);
        }
        return rtrim($this->configuration->getString(SeablastConstant::SB_APP_ROOT_ABSOLUTE_URL), '/')
            . $safeReturnUrl;
    }

    /**
     * Returns the configured user route as a normalized app-relative path.
     *
     * @return string
     */
    private function getUserRoute(): string
    {
        $userRoute = '/' . ltrim($this->userRoute, '/');
        return $userRoute === '/' ? '/' : rtrim($userRoute, '/');
    }

    /**
     * Checks the CSRF token submitted through a form.
     *
     * @return bool
     */
    private function hasValidCsrfToken(): bool
    {
        if (!isset($this->superglobals->post['csrfToken']) || !is_string($this->superglobals->post['csrfToken'])) {
            return false;
        }
        $csrfTokenManager = new CsrfTokenManager();
        return $csrfTokenManager->isTokenValid(new CsrfToken('sb_json', $this->superglobals->post['csrfToken']));
    }

    /**
     * Different response for the current authentication state.
     * @return stdClass
     * @throw \Exception if unimplemented HTTP method call
     */
    public function knowledge(): stdClass
    {
        $method = $this->superglobals->server['REQUEST_METHOD'] ?? '';
        if ($method === 'HEAD') {
            $this->sendConfirmationHeaders();
            return (object) ['showLogin' => false, 'showLogout' => false, 'message' => ''];
        }
        $authenticated = $this->user->isAuthenticated();
        if (
            ($method === 'GET' && (array_key_exists(self::TOKEN_PARAMETER, $this->superglobals->get)
                || array_key_exists(self::CONFIRMATION_PARAMETER, $this->superglobals->get)))
            || ($method === 'POST' && (array_key_exists('loginAction', $this->superglobals->post)
                || array_key_exists(self::CONFIRMATION_PARAMETER, $this->superglobals->post)))
        ) {
            $this->sendConfirmationHeaders();
            if ($method === 'GET' && array_key_exists(self::TOKEN_PARAMETER, $this->superglobals->get)) {
                return $this->beginLoginConfirmation($authenticated);
            }
            return $this->processLoginConfirmation($authenticated, $method === 'POST');
        }
        if ($authenticated) {
            if (isset($this->superglobals->get['logout'])) {
                $this->user->logout();
                return (object) [
                        'redirectionUrl' => $this->configuration->getString(SeablastConstant::SB_APP_ROOT_ABSOLUTE_URL)
                        . $this->userRoute, // TODO go home instead?
                ];
            }
            return (object) [
                    'showLogin' => false,
                    'showLogout' => true,
                    'message' => 'Nyní jste přihlášeni jako ' .
                        $this->user->getEmail() . ', užijte si to.',
            ];
        }
        if ($method === 'GET') {
            // auto re-login attempt if Remember me cookie allowed
            if (
                $this->configuration->flag->status(AuthConstant::FLAG_REMEMBER_ME_COOKIE) &&
                $this->user->doYouRememberMe(// let through only strings
                    array_filter(
                        $_COOKIE,
                        function ($item) {
                            return is_string($item);
                        }
                    )
                )
            ) {
                Debugger::barDump('Auto-relogin.');
                return (object) [// Refresh after login as with a valid token, using the current request as the target.
                        'redirectionUrl' =>
                        rtrim($this->configuration->getString(SeablastConstant::SB_APP_ROOT_ABSOLUTE_URL), '/')
                        . $this->getCurrentReturnUrl(),
                        'httpCode' => 303,
                ];
            }
        }
        $emailLogin = new EmailLoginForm($this->configuration);
        if ($emailLogin->isMisconfigured()) {
            Debugger::log('Email login disabled: incomplete Turnstile configuration.', ILogger::WARNING);
        }
        if ($method === 'GET') {
            // First visit
            return (object) [
                'showLogin' => true,
                'showLogout' => false,
                'message' => $this->loginMessage($emailLogin),
            ];
        } elseif ($method === 'POST') {
            if (array_key_exists('email', $this->superglobals->post) && !$emailLogin->isAvailable()) {
                return $this->loginError(false, 'Přihlášení e-mailem momentálně není dostupné.');
            }
            if ((isset($this->superglobals->post['csrfToken'])) && (isset($this->superglobals->post['email']))) {
                $email = $this->superglobals->post['email'];
                // validate email
                if (!is_string($email) || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
                    return (object) [
                            'showLogin' => true,
                            'showLogout' => false,
                            'message' => 'Invalid email format.',
                    ];
                }
                // CSRF token validation
                if (!$this->hasValidCsrfToken()) {
                    Debugger::barDump("CSRF token mismatch", 'ERROR on input');
                    Debugger::log("CSRF token mismatch", ILogger::ERROR);
                    return (object) [
                            'showLogin' => true,
                            'showLogout' => false,
                            'message' => 'Token mismatch.',
                    ];
                }
                $verifier = $this->turnstileVerifier ?? new TurnstileVerifier($this->configuration);
                $turnstileToken = $this->superglobals->post['cf-turnstile-response'] ?? null;
                $turnstileEnabled = $verifier->isEnabled();
                if ($turnstileEnabled && !is_string($turnstileToken)) {
                    Debugger::log('Turnstile verification rejected: missing_or_non_string_token', ILogger::DEBUG);
                }
                if (
                    (!$turnstileEnabled && $emailLogin->getSiteKey() !== '')
                    || ($turnstileEnabled && (!is_string($turnstileToken) || !$verifier->verify($turnstileToken)))
                ) {
                    return (object) [
                        'showLogin' => true,
                        'showLogout' => false,
                        'message' => 'Ověření proti spamu se nezdařilo. Zkuste to prosím znovu.',
                    ];
                }
                // Assertion only for static analysis as it was already checked above with filter_var.
                Assert::email($email);
                try {
                    if ($this->user->isLoginEmailRecentlyRequested($email)) {
                        $this->user->assertRegistrationAllowed($email);
                    } else {
                        // All is ok. Send the login email.
                        $this->sendLoginEmail($email, $this->user->login($email));
                    }
                } catch (RegistrationDomainDeniedException $exception) {
                    return $this->loginError(false, RegistrationDomainDeniedException::USER_MESSAGE);
                }
                return (object) [
                        'showLogin' => false,
                        'showLogout' => false,
                        'message' => 'Na zadaný email vám přijde přihlašovací odkaz. Proklikněte ho.'
                        . ' Žádná hesla nejsou třeba.',
                ];
            }
        }
        throw new \RuntimeException(
            'Wrong HTTP request: ' . (string) print_r($this->superglobals->server['REQUEST_METHOD'], true)
            . ' (or POST API call requires authentication)'
        );
    }

    /**
     * Shows a generic error while preserving any existing authentication.
     */
    private function loginError(bool $authenticated, string $message = ''): stdClass
    {
        if ($message === '') {
            $message = 'Přihlašovací odkaz je neplatný nebo vypršel.';
            if (!$authenticated && (new EmailLoginForm($this->configuration))->isAvailable()) {
                $message .= ' Vyžádejte si nový odkaz.';
            }
        }
        return (object) [
            'showLogin' => !$authenticated,
            'showLogout' => $authenticated,
            'message' => $message,
        ];
    }

    private function loginMessage(EmailLoginForm $emailLogin): string
    {
        if ($emailLogin->isAvailable()) {
            return 'Zalogujte se. Na zadaný email vám přijde webová adresa, '
                . 'přes kterou se přihlásíte. Žádná hesla nejsou třeba.';
        }
        $socialLogin = $this->configuration->flag->status(AuthConstant::FLAG_USE_SOCIAL_LOGIN)
            && ($this->configuration->exists(AuthConstant::GOOGLE_CLIENT_ID)
                || ($this->configuration->exists(AuthConstant::FACEBOOK_APP_ID)
                    && $this->configuration->exists(AuthConstant::FACEBOOK_APP_SECRET)));
        return $socialLogin ? 'Přihlaste se.' : 'Přihlášení momentálně není dostupné.';
    }

    /**
     * Renders or explicitly confirms the account shown when the email link was opened.
     */
    private function processLoginConfirmation(bool $authenticated, bool $post): stdClass
    {
        $input = $post ? $this->superglobals->post : $this->superglobals->get;
        $id = $input[self::CONFIRMATION_PARAMETER] ?? null;
        $confirmations = $this->getLoginConfirmations();
        $confirmation = is_string($id) ? ($confirmations[$id] ?? null) : null;
        if (!is_string($id) || $confirmation === null) {
            return $this->loginError($authenticated);
        }
        if ($confirmation['sourceUserId'] !== ($authenticated ? $this->user->getUserId() : null)) {
            $this->discardLoginConfirmation($id);
            return $this->loginError($authenticated, 'Přihlášený účet se změnil. Otevřete přihlašovací odkaz znovu.');
        }
        if ($post) {
            $action = $input['loginAction'] ?? null;
            if (!$this->hasValidCsrfToken() || !in_array($action, ['confirm', 'cancel'], true)) {
                return $this->loginError($authenticated, 'Potvrzení se nezdařilo. Otevřete přihlašovací odkaz znovu.');
            }
            if ($action === 'cancel') {
                $this->discardLoginConfirmation($id);
                return (object) ['redirectionUrl' => $this->getAbsoluteUserUrl(false), 'httpCode' => 303];
            }
        }
        $identity = $this->user->getIdentityForEmailToken($confirmation['token']);
        if ($identity === null || $identity['userId'] !== $confirmation['userId']) {
            $this->discardLoginConfirmation($id);
            return $this->loginError($authenticated);
        }
        if (!$post) {
            return (object) [
                'showLogin' => false,
                'showLogout' => false,
                'message' => '',
                'showLoginConfirmation' => true,
                'currentEmail' => $authenticated ? $this->user->getEmail() : null,
                'targetEmail' => $identity['email'],
                'loginConfirmationId' => $id,
                'loginConfirmationUrl' => $this->getAbsoluteUserUrl(false),
            ];
        }
        if (session_status() !== PHP_SESSION_ACTIVE || !session_regenerate_id(true)) {
            return $this->loginError($authenticated, 'Přihlášení se nezdařilo. Zkuste to prosím znovu.');
        }
        try {
            if (!$this->user->loginWithEmailToken($confirmation['token'], $confirmation['userId'])) {
                $this->discardLoginConfirmation($id);
                return $this->loginError($authenticated);
            }
        } catch (\Throwable $exception) {
            // Exception messages can contain database details; log only the failure category.
            Debugger::log('Email login confirmation failed: ' . get_class($exception), ILogger::ERROR);
            return $this->loginError($authenticated, 'Přihlášení se nezdařilo. Zkuste to prosím znovu.');
        }
        unset($_SESSION[$this->getConfirmationSessionKey()]);
        (new CsrfTokenManager())->removeToken('sb_json');
        // This answer wouldn't show the menu for authenticated users
        //return (object) [
        //    'showLogin' => false,
        //    'showLogout' => true,
        //    'message' => 'Právě jste se přihlásili jako ' . $this->user->getEmail() . ', užijte si to.'
        //    . ' <a href="../content-root">Moje kroniky</a>', // HTML is displayed escaped
        //];
        // ... so refresh the page ;-)
        return (object) ['redirectionUrl' => $confirmation['redirectUrl'], 'httpCode' => 303];
    }

    /**
     * Validates and normalizes an app-relative return target.
     *
     * @param string $returnUrl
     * @return string|null
     */
    private function sanitizeReturnUrl(string $returnUrl): ?string
    {
        if (
            $returnUrl === '' ||
            $returnUrl[0] !== '/' ||
            strpos($returnUrl, '//') === 0 ||
            preg_match('/[\\x00-\\x1F\\x7F\\\\]/', $returnUrl) === 1
        ) {
            return null;
        }
        $parts = parse_url($returnUrl);
        if (
            $parts === false ||
            isset($parts['scheme']) ||
            isset($parts['host']) ||
            isset($parts['user']) ||
            isset($parts['pass']) ||
            isset($parts['fragment']) ||
            !isset($parts['path'])
        ) {
            return null;
        }

        $decodedPath = $parts['path'];
        for ($iteration = 0; $iteration < 3; $iteration++) {
            $nextDecodedPath = rawurldecode($decodedPath);
            if ($nextDecodedPath === $decodedPath) {
                break;
            }
            $decodedPath = $nextDecodedPath;
        }
        if (
            strpos($decodedPath, '//') === 0 ||
            preg_match('/[\\x00-\\x1F\\x7F\\\\]/', $decodedPath) === 1
        ) {
            return null;
        }
        foreach (explode('/', $decodedPath) as $segment) {
            if ($segment === '.' || $segment === '..') {
                return null;
            }
        }

        $query = [];
        if (isset($parts['query'])) {
            parse_str($parts['query'], $query);
        }
        unset($query[self::TOKEN_PARAMETER], $query[self::RETURN_URL_PARAMETER], $query[self::CONFIRMATION_PARAMETER]);
        $queryString = http_build_query($query, '', '&', PHP_QUERY_RFC3986);
        return $parts['path'] . ($queryString === '' ? '' : '?' . $queryString);
    }

    /**
     * Keeps confirmation pages private and prevents referrer leakage and framing.
     */
    private function sendConfirmationHeaders(): void
    {
        header('Cache-Control: no-store');
        header('Referrer-Policy: no-referrer');
        header('X-Frame-Options: DENY');
        header("Content-Security-Policy: frame-ancestors 'none'", false);
    }

    /**
     * Sends registration or login email with URL with token.
     *
     * URL is placed instead of %URL% in AuthConstant::TEXT_EMAIL_XXX. The email is multipart/alternative:
     * plain text with the URL on its own line and HTML with a button labelled by AuthConstant::BUTTON_EMAIL_XXX.
     *
     * @param string $emailAddress
     * @param string $token
     * @return void
     */
    private function sendLoginEmail(string $emailAddress, string $token): void
    {
        $loginUrl = $this->buildLoginUrl($token);
        $isNewUser = $this->user->isNewUser();
        $template = $this->configuration->getString(
            $isNewUser ? AuthConstant::TEXT_EMAIL_REGISTRATION : AuthConstant::TEXT_EMAIL_LOGIN
        );
        $plainText = LoginEmailRenderer::plainText($template, $loginUrl);
        if (!$this->configuration->flag->status(SeablastConstant::USER_MAIL_ENABLED)) {
            Debugger::barDump('Sending emails is not enabled');
            return;
        }
        $sender = new MailOut($this->configuration);
        $subject = $this->configuration->getString(
            $isNewUser ? AuthConstant::SUBJECT_EMAIL_REGISTRATION : AuthConstant::SUBJECT_EMAIL_LOGIN
        );
        $buttonLabel = $this->configuration->getString(
            $isNewUser ? AuthConstant::BUTTON_EMAIL_REGISTRATION : AuthConstant::BUTTON_EMAIL_LOGIN
        );
        $sender->send(
            $emailAddress,
            $subject,
            $plainText,
            [
                'html' => LoginEmailRenderer::html($template, $loginUrl, $buttonLabel),
            ]
        );
        Debugger::barDump($this->configuration->getString(SeablastConstant::FROM_MAIL_ADDRESS), 'Email sent from');
    }
}
