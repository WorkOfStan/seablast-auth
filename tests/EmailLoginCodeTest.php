<?php

declare(strict_types=1);

namespace Seablast\Auth\Tests;

use Latte\Engine;
use PHPUnit\Framework\TestCase;
use Seablast\Auth\AuthConstant;
use Seablast\Auth\EmailLoginCode;
use Seablast\Auth\EmailLoginCodeSecret;
use Seablast\Auth\LoginEmailRenderer;
use Seablast\Seablast\SeablastConfiguration;
use Tracy\Debugger;
use Tracy\ILogger;

class EmailLoginCodeTest extends TestCase
{
    public function testAvailabilityAndSecretIsolation(): void
    {
        $config = new SeablastConfiguration();
        $configure = require __DIR__ . '/../conf/app.conf.php';
        $this->assertIsCallable($configure);
        $configure($config);
        foreach (['loginCode', 'cf-turnstile-response'] as $field) {
            $this->assertContains($field, Debugger::$keysToHide);
            $this->assertContains($field, Debugger::getBlueScreen()->keysToHide);
        }
        $server = ['HTTP_HOST' => 'example.test', 'HTTPS' => 'on'];
        $bytes = random_bytes(32);
        $key = bin2hex($bytes);
        $logger = Debugger::getLogger();
        $log = $this->createMock(ILogger::class);
        $log->expects($this->exactly(5))->method('log')->with(
            $this->logicalNot($this->stringContains($key)),
            ILogger::WARNING
        );
        Debugger::setLogger($log);
        try {
            $this->assertNull(EmailLoginCode::forRequest($config, $server));
            $config->flag->activate(AuthConstant::FLAG_USE_EMAIL_LOGIN_CODE);
            $this->assertNull(EmailLoginCode::forRequest($config, $server));
            $config->flag->activate(AuthConstant::FLAG_USE_EMAIL_LOGIN);
            $this->assertNull(EmailLoginCode::forRequest($config, $server));
            EmailLoginCodeSecret::configure($config, $key);
            $this->assertNull(EmailLoginCode::forRequest($config, ['HTTPS' => 'off'] + $server));
            $codes = EmailLoginCode::forRequest($config, $server);
            $this->assertNotNull($codes);
            $this->assertStringNotContainsString($key, print_r([$config, $codes], true));
            $this->assertFalse(EmailLoginCodeSecret::isConfigured(clone $config));
            $hash = $codes->codeHash('request-a', '00000000');
            $this->assertSame(hash_hmac('sha256', 'email-login-code:request-a:00000000', $bytes), $hash);
            $this->assertNotSame($hash, $codes->codeHash('request-b', '00000000'));
            foreach (['', str_repeat('z', 64), substr($key, 1)] as $invalid) {
                EmailLoginCodeSecret::configure($config, $invalid);
                $this->assertNull(EmailLoginCode::forRequest($config, $server));
            }
        } finally {
            Debugger::setLogger($logger);
        }
    }

    public function testCodeFormatAndNormalization(): void
    {
        $generated = EmailLoginCode::generate();
        $this->assertSame(8, strlen($generated));
        $this->assertSame($generated, EmailLoginCode::normalize(EmailLoginCode::format($generated)));
        $this->assertSame('0012 7395', EmailLoginCode::format('00127395'));
        foreach (['00127395', '0012 7395'] as $value) {
            $this->assertSame('00127395', EmailLoginCode::normalize($value));
        }
        foreach ([null, [], 12345678, '1234567', '123456789', "12345678\n", '1234  5678', '１２３４５６７８'] as $bad) {
            $this->assertNull(EmailLoginCode::normalize($bad));
        }
    }

    public function testConfiguredLimits(): void
    {
        $config = new SeablastConfiguration();
        $configure = require __DIR__ . '/../conf/app.conf.php';
        $this->assertIsCallable($configure);
        $configure($config);
        $this->assertSame(3, $config->getInt(AuthConstant::EMAIL_CODE_REQUEST_ACCOUNT_LIMIT));
        $this->assertSame(20, $config->getInt(AuthConstant::EMAIL_CODE_REQUEST_IP_LIMIT));
        $this->assertSame(200, $config->getInt(AuthConstant::EMAIL_CODE_REQUEST_APP_LIMIT));
        $this->assertSame(15, $config->getInt(AuthConstant::EMAIL_CODE_FAILURE_ACCOUNT_LIMIT));
        $this->assertSame(50, $config->getInt(AuthConstant::EMAIL_CODE_FAILURE_IP_LIMIT));
        $this->assertSame(500, $config->getInt(AuthConstant::EMAIL_CODE_FAILURE_APP_LIMIT));
    }

    public function testEmailAlternatives(): void
    {
        $url = 'https://example.test/user?token=test';
        foreach (["Link: %URL%\n\n%CODE%", 'Link: %URL%'] as $template) {
            foreach ([null, '00127395'] as $code) {
                foreach (
                    [
                    LoginEmailRenderer::plainText($template, $url, $code),
                    LoginEmailRenderer::html($template, $url, 'Login', $code),
                    ] as $body
                ) {
                    $this->assertStringContainsString($url, $body);
                    $this->assertStringNotContainsString('%CODE%', $body);
                    $this->assertSame($code === null ? 0 : 1, substr_count($body, '0012 7395'));
                }
            }
        }
    }

    public function testTurnstileInBothForms(): void
    {
        $config = new SeablastConfiguration();
        $config->flag->activate(AuthConstant::FLAG_USE_EMAIL_LOGIN)->activate(AuthConstant::FLAG_USE_EMAIL_LOGIN_CODE);
        $config->setString(AuthConstant::CLOUDFLARE_TURNSTILE_SITE_KEY, 'site')
            ->setString(AuthConstant::CLOUDFLARE_TURNSTILE_SECRET_KEY, 'private-key')
            ->setString(AuthConstant::CLOUDFLARE_TURNSTILE_HOSTNAMES, 'example.test');
        foreach ([true, false] as $showLogin) {
            $html = (new Engine())->renderToString(__DIR__ . '/../views/user-control.latte', [
                'configuration' => $config,
                'showLogin' => $showLogin,
                'loginCodeRequest' => 'request-id',
                'loginCodeUrl' => '/user',
                'showLogout' => false,
                'csrfToken' => 'csrf',
                'cspNonce' => 'nonce',
                'message' => '',
            ]);
            $this->assertSame(1, substr_count($html, 'turnstile/v0/api.js'));
            $this->assertSame(1, substr_count($html, 'nonce="nonce"'));
            $this->assertSame((int) $showLogin, substr_count($html, 'data-action="login_email"'));
            $this->assertStringContainsString('class="sb-auth-login-code"', $html);
            $this->assertStringContainsString('class="sb-auth-login-code__code"', $html);
            $this->assertStringContainsString('class="cf-turnstile sb-auth-login-code__captcha"', $html);
            $this->assertStringContainsString('data-action="login_code"', $html);
            $this->assertStringContainsString('pattern="[0-9]{4} ?[0-9]{4}"', html_entity_decode($html));
            $this->assertStringNotContainsString('private-key', $html);
        }
    }
}
