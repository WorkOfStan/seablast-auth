<?php

declare(strict_types=1);

namespace Seablast\Auth;

use Seablast\Seablast\SeablastConfiguration;
use Seablast\Seablast\SeablastRequestContext;
use Tracy\Debugger;
use Tracy\ILogger;

/** @internal Request-scoped code policy and domain-separated signatures. */
final class EmailLoginCode
{
    /** @var SeablastConfiguration */
    private $configuration;
    /** @var string */
    private $ip;

    private function __construct(SeablastConfiguration $configuration, string $ip)
    {
        $this->configuration = $configuration;
        $this->ip = $ip;
    }

    public function accountHash(string $email): string
    {
        return EmailLoginCodeSecret::sign($this->configuration, 'email-account:' . strtolower($email));
    }

    public function codeHash(string $requestId, string $code): string
    {
        return EmailLoginCodeSecret::sign($this->configuration, 'email-login-code:' . $requestId . ':' . $code);
    }

    public static function format(string $code): string
    {
        return substr($code, 0, 4) . ' ' . substr($code, 4);
    }

    /** @param mixed[] $server */
    public static function forRequest(SeablastConfiguration $configuration, array $server): ?self
    {
        if (
            !$configuration->flag->status(AuthConstant::FLAG_USE_EMAIL_LOGIN_CODE)
            || !(new EmailLoginForm($configuration))->isAvailable()
        ) {
            return null;
        }
        if (!EmailLoginCodeSecret::isConfigured($configuration)) {
            Debugger::log('Email login codes disabled: missing or invalid secret.', ILogger::WARNING);
            return null;
        }
        $context = new SeablastRequestContext($configuration, $server);
        if (!$context->isHttps()) {
            Debugger::log('Email login codes disabled: HTTPS required.', ILogger::WARNING);
            return null;
        }
        // Unresolved clients share one conservative IP bucket.
        return new self($configuration, $context->getClientIp() ?? 'unknown');
    }

    public static function generate(): string
    {
        return sprintf('%08d', random_int(0, 99999999));
    }

    public function ipHash(): string
    {
        return EmailLoginCodeSecret::sign($this->configuration, 'email-ip:' . $this->ip);
    }

    /**
     * Read a configured email code rate limit, enforcing a minimum of one.
     *
     * @param string $key Configuration key for the rate limit.
     * @return int Configured limit, or one if the value is less than one.
     */
    public function limit(string $key): int
    {
        return max(1, $this->configuration->getInt($key));
    }

    /** @param mixed $value */
    public static function normalize($value): ?string
    {
        if (!is_string($value) || strlen($value) > 9 || preg_match('/\A[0-9]{4} ?[0-9]{4}\z/', $value) !== 1) {
            return null;
        }
        return str_replace(' ', '', $value);
    }

    public function proof(string $requestId, string $hash, string $confirmationId): string
    {
        return EmailLoginCodeSecret::sign(
            $this->configuration,
            'email-confirmation:' . $requestId . ':' . $hash . ':' . $confirmationId
        );
    }
}
