<?php

declare(strict_types=1);

namespace Seablast\Auth\Tests;

use Latte\Engine;
use PHPUnit\Framework\TestCase;
use ReflectionClass;
use ReflectionProperty;
use Seablast\Auth\AuthConstant;
use Seablast\Auth\IdentityManager;
use Seablast\Auth\TurnstileVerifier;
use Seablast\Auth\UserModel;
use Seablast\Seablast\SeablastConfiguration;
use Seablast\Seablast\SeablastConstant;
use Seablast\Seablast\Superglobals;
use Symfony\Component\Security\Csrf\CsrfTokenManager;
use Tracy\Debugger;
use Tracy\ILogger;

class TurnstileFormTest extends TestCase
{
    private function applyDefaults(SeablastConfiguration $configuration): void
    {
        $defaults = require __DIR__ . '/../conf/app.conf.php';
        if (!is_callable($defaults)) {
            $this->fail('The bundled configuration must return a callable.');
        }
        $defaults($configuration);
    }

    private function configuration(bool $protected): SeablastConfiguration
    {
        $configuration = new SeablastConfiguration();
        $configuration->flag->activate(AuthConstant::FLAG_USE_EMAIL_LOGIN);
        if ($protected) {
            $configuration->setString(AuthConstant::CLOUDFLARE_TURNSTILE_SITE_KEY, ' public-site ');
            $configuration->setString(AuthConstant::CLOUDFLARE_TURNSTILE_SECRET_KEY, 'private-secret-value');
            $configuration->setString(AuthConstant::CLOUDFLARE_TURNSTILE_HOSTNAMES, 'example.test');
        }
        return $configuration;
    }

    /** @param mixed[] $post */
    private function model(
        SeablastConfiguration $configuration,
        IdentityManager $identity,
        array $post = [],
        ?TurnstileVerifier $verifier = null
    ): UserModel {
        $model = (new ReflectionClass(UserModel::class))->newInstanceWithoutConstructor();
        $properties = [
            'configuration' => $configuration,
            'superglobals' => new Superglobals([], $post, ['REQUEST_METHOD' => $post === [] ? 'GET' : 'POST']),
            'turnstileVerifier' => $verifier,
            'user' => $identity,
            'userRoute' => '/user',
        ];
        foreach ($properties as $name => $value) {
            $property = new ReflectionProperty(UserModel::class, $name);
            $property->setAccessible(true);
            $property->setValue($model, $value);
        }
        return $model;
    }

    public function testDisabledAndIncompleteFormsRejectDirectPosts(): void
    {
        $disabled = $this->configuration(true);
        $this->applyDefaults($disabled);
        $disabled->flag->activate(SeablastConstant::USER_MAIL_ENABLED);
        $cases = [new SeablastConfiguration(), $disabled];
        foreach (
            [
            AuthConstant::CLOUDFLARE_TURNSTILE_SITE_KEY,
            AuthConstant::CLOUDFLARE_TURNSTILE_SECRET_KEY,
            AuthConstant::CLOUDFLARE_TURNSTILE_HOSTNAMES,
            ] as $key
        ) {
            $cases[] = $this->configuration(true)->setString($key, '  ');
            $cases[] = $this->configuration(false)->setString($key, 'only-setting');
        }
        $cases[] = $this->configuration(true)->setString(AuthConstant::CLOUDFLARE_TURNSTILE_HOSTNAMES, ' , ');
        $logger = Debugger::getLogger();
        $log = $this->createMock(ILogger::class);
        $log->expects($this->exactly(2 * (count($cases) - 2)))->method('log')
            ->with('Email login disabled: incomplete Turnstile configuration.', ILogger::WARNING);
        Debugger::setLogger($log);
        try {
            foreach ($cases as $configuration) {
                $identity = $this->getMockBuilder(IdentityManager::class)->disableOriginalConstructor()->getMock();
                $identity->method('isAuthenticated')->willReturn(false);
                $identity->expects($this->never())->method('isLoginEmailRecentlyRequested');
                $identity->expects($this->never())->method('login');
                $verifier = $this->getMockBuilder(TurnstileVerifier::class)->disableOriginalConstructor()->getMock();
                $verifier->expects($this->never())->method('verify');
                $params = $this->model($configuration, $identity)->knowledge();
                $this->assertSame('Přihlášení momentálně není dostupné.', $params->message);
                $params->configuration = $configuration;
                $params->csrfToken = (new CsrfTokenManager())->getToken('sb_json')->getValue();
                $html = (new Engine())->renderToString(__DIR__ . '/../views/login-form.latte', (array) $params);
                $hidden = ['<form', 'name="email"', 'name="csrfToken"', 'submit', 'turnstile', 'private-secret'];
                foreach ($hidden as $text) {
                    $this->assertStringNotContainsString($text, $html);
                }
                $result = $this->model($configuration, $identity, [
                    'email' => 'user@example.test',
                    'csrfToken' => $params->csrfToken,
                    'cf-turnstile-response' => 'token',
                ], $verifier)->knowledge();
                $this->assertSame('Přihlášení e-mailem momentálně není dostupné.', $result->message);
            }
        } finally {
            Debugger::setLogger($logger);
        }
    }

    public function testDisabledVerifierCannotBypassConfiguredTurnstile(): void
    {
        $identity = $this->getMockBuilder(IdentityManager::class)->disableOriginalConstructor()->getMock();
        $identity->method('isAuthenticated')->willReturn(false);
        $identity->expects($this->never())->method('isLoginEmailRecentlyRequested');
        $identity->expects($this->never())->method('login');
        $verifier = new TurnstileVerifier(new SeablastConfiguration());
        $result = $this->model($this->configuration(true), $identity, [
            'email' => 'user@example.test',
            'csrfToken' => (new CsrfTokenManager())->getToken('sb_json')->getValue(),
            'cf-turnstile-response' => 'token',
        ], $verifier)->knowledge();
        $this->assertSame('Ověření proti spamu se nezdařilo. Zkuste to prosím znovu.', $result->message);
    }

    public function testPostGatePrecedesSideEffectsAndPreservesThrottle(): void
    {
        $csrf = (new CsrfTokenManager())->getToken('sb_json')->getValue();
        $cases = [
            ['token', false, true, 'user@example.test', $csrf],
            [null, false, true, 'user@example.test', $csrf],
            [['token'], false, true, 'user@example.test', $csrf],
            ['token', true, true, 'user@example.test', $csrf],
            [null, true, false, 'user@example.test', $csrf],
            ['token', false, true, 'invalid-email', $csrf],
            ['token', false, true, 'user@example.test', 'invalid-csrf'],
        ];
        $logger = Debugger::getLogger();
        Debugger::setLogger($this->createMock(ILogger::class));
        try {
            foreach ($cases as [$token, $accepted, $enabled, $email, $submittedCsrf]) {
                $validInput = $email !== 'invalid-email' && $submittedCsrf === $csrf;
                $verifier = $this->getMockBuilder(TurnstileVerifier::class)->disableOriginalConstructor()->getMock();
                $verifier->method('isEnabled')->willReturn($enabled);
                $verifier->expects($validInput && $enabled && is_string($token) ? $this->once() : $this->never())
                    ->method('verify')->willReturn($accepted);
                $identity = $this->getMockBuilder(IdentityManager::class)->disableOriginalConstructor()->getMock();
                $identity->method('isAuthenticated')->willReturn(false);
                $identity->expects($accepted ? $this->once() : $this->never())
                    ->method('isLoginEmailRecentlyRequested')->willReturn(true);
                // login creates the user and token; rejected requests must never reach it or mail delivery.
                $identity->expects($this->never())->method('login');
                $model = $this->model($this->configuration($enabled), $identity, [
                    'email' => $email,
                    'csrfToken' => $submittedCsrf,
                    'cf-turnstile-response' => $token,
                ], $verifier);
                $result = $model->knowledge();
                $this->assertSame(!$accepted, $result->showLogin);
            }
        } finally {
            Debugger::setLogger($logger);
        }
    }

    public function testSocialLoginRemainsAvailableWithoutEmail(): void
    {
        $configuration = new SeablastConfiguration();
        $this->applyDefaults($configuration);
        $configuration->setString(SeablastConstant::SB_APP_ROOT_ABSOLUTE_URL, 'https://example.test')
            ->setInt(SeablastConstant::SB_WEB_FORCE_ASSET_VERSION, 1)
            ->setString(AuthConstant::FACEBOOK_APP_ID, 'facebook-client')
            ->setString(AuthConstant::FACEBOOK_APP_SECRET, 'facebook-secret')
            ->setString(AuthConstant::GOOGLE_CLIENT_ID, 'google-client');
        $identity = $this->getMockBuilder(IdentityManager::class)->disableOriginalConstructor()->getMock();
        $identity->method('isAuthenticated')->willReturn(false);
        $params = $this->model($configuration, $identity)->knowledge();
        $this->assertSame('Přihlaste se.', $params->message);
        $params->configuration = $configuration;
        $html = (new Engine())->renderToString(__DIR__ . '/../views/user-control.latte', (array) $params);
        $this->assertStringContainsString('class="sb-auth-user-control"', $html);
        $this->assertStringContainsString('class="sb-auth-user-control__google"', $html);
        $this->assertStringContainsString('class="sb-auth-user-control__facebook"', $html);
        $this->assertStringContainsString('g_id_signin', $html);
        $this->assertStringContainsString('fb:login-button', $html);
        $this->assertStringNotContainsString('facebook-secret', $html);
        $this->assertStringNotContainsString('name="email"', $html);
    }

    public function testSuccessfulVerificationReachesLogin(): void
    {
        $configuration = $this->configuration(true);
        $configuration->setString(SeablastConstant::SB_APP_ROOT_ABSOLUTE_URL, 'https://example.test');
        $configuration->setString(AuthConstant::TEXT_EMAIL_LOGIN, 'Login: %URL%');
        $configuration->flag->deactivate(SeablastConstant::USER_MAIL_ENABLED);
        $verifier = $this->getMockBuilder(TurnstileVerifier::class)->disableOriginalConstructor()->getMock();
        $verifier->method('isEnabled')->willReturn(true);
        $verifier->expects($this->once())->method('verify')->with('token')->willReturn(true);
        $identity = $this->getMockBuilder(IdentityManager::class)->disableOriginalConstructor()->getMock();
        $identity->method('isAuthenticated')->willReturn(false);
        $identity->expects($this->once())->method('isLoginEmailRecentlyRequested')->willReturn(false);
        $identity->expects($this->once())->method('login')->with('user@example.test')->willReturn('email-token');
        $identity->method('isNewUser')->willReturn(false);
        $model = $this->model($configuration, $identity, [
            'email' => 'user@example.test',
            'csrfToken' => (new CsrfTokenManager())->getToken('sb_json')->getValue(),
            'cf-turnstile-response' => 'token',
        ], $verifier);
        $this->assertFalse($model->knowledge()->showLogin);
    }

    public function testWidgetRenderingNeverExposesSecret(): void
    {
        foreach ([[false, null], [false, 'test-nonce'], [true, null], [true, 'test-nonce']] as [$enabled, $nonce]) {
            $configuration = $this->configuration($enabled);
            if (!$enabled && $nonce !== null) {
                $configuration->setString(AuthConstant::CLOUDFLARE_TURNSTILE_SITE_KEY, ' ')
                    ->setString(AuthConstant::CLOUDFLARE_TURNSTILE_SECRET_KEY, '')
                    ->setString(AuthConstant::CLOUDFLARE_TURNSTILE_HOSTNAMES, ' ');
            }
            $parameters = [
                'configuration' => $configuration,
                'csrfToken' => 'csrf',
                'message' => '',
                'showLogin' => true,
                'showLogout' => false,
            ];
            if ($nonce !== null) {
                $parameters['cspNonce'] = $nonce;
            }
            $html = (new Engine())->renderToString(__DIR__ . '/../views/login-form.latte', $parameters);
            $this->assertStringContainsString('class="sb-auth-login-form__email"', $html);
            $this->assertStringContainsString('class="sb-auth-login-form__submit"', $html);
            $captcha = 'cf-turnstile sb-auth-login-form__captcha';
            $this->assertSame($enabled, strpos($html, $captcha) !== false);
            $this->assertStringContainsString('name="email"', $html);
            $this->assertStringContainsString('name="csrfToken"', $html);
            $this->assertSame($enabled, strpos($html, 'data-sitekey="public-site"') !== false);
            $this->assertSame($enabled, strpos($html, 'data-action="login_email"') !== false);
            $script = 'https://challenges.cloudflare.com/turnstile/v0/api.js';
            $this->assertSame($enabled, strpos($html, $script) !== false);
            if ($enabled && $nonce !== null) {
                $this->assertStringContainsString('nonce="' . $nonce . '"', $html);
            } else {
                $this->assertStringNotContainsString(' nonce', $html);
            }
            $this->assertStringNotContainsString('private-secret-value', $html);
        }
    }
}
