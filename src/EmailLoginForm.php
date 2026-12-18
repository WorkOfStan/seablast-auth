<?php

declare(strict_types=1);

namespace Seablast\Auth;

use Seablast\Seablast\SeablastConfiguration;

/** Shared policy for rendering the form and accepting requests for new email links. */
final class EmailLoginForm
{
    /** @var bool */
    private $enabled;
    /** @var bool */
    private $incomplete = false;
    /** @var string */
    private $siteKey = '';

    public function __construct(SeablastConfiguration $configuration)
    {
        $this->enabled = $configuration->flag->status(AuthConstant::FLAG_USE_EMAIL_LOGIN);
        if (!$this->enabled) {
            return;
        }

        $this->siteKey = self::configuredString($configuration, AuthConstant::CLOUDFLARE_TURNSTILE_SITE_KEY);
        $secret = self::configuredString($configuration, AuthConstant::CLOUDFLARE_TURNSTILE_SECRET_KEY);
        $hosts = self::configuredString($configuration, AuthConstant::CLOUDFLARE_TURNSTILE_HOSTNAMES);
        if ($this->siteKey !== '' || $secret !== '' || $hosts !== '') {
            $this->incomplete = $this->siteKey === '' || $secret === '' || TurnstileVerifier::hostnames($hosts) === [];
        }
    }

    private static function configuredString(SeablastConfiguration $configuration, string $key): string
    {
        return $configuration->exists($key) ? trim($configuration->getString($key)) : '';
    }

    public function getSiteKey(): string
    {
        return $this->siteKey;
    }

    public function isAvailable(): bool
    {
        return $this->enabled && !$this->incomplete;
    }

    public function isMisconfigured(): bool
    {
        return $this->incomplete;
    }
}
