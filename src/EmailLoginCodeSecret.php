<?php

declare(strict_types=1);

namespace Seablast\Auth;

use Seablast\Seablast\SeablastConfiguration;
use SplObjectStorage;

/** Keep the key outside the configuration object dumped by the framework. */
final class EmailLoginCodeSecret
{
    /** @var SplObjectStorage<SeablastConfiguration, string>|null */
    private static $keys;

    public static function configure(SeablastConfiguration $configuration, string $hex): void
    {
        if (self::$keys === null) {
            self::$keys = new SplObjectStorage();
        }
        unset(self::$keys[$configuration]);
        if (preg_match('/\A[0-9a-fA-F]{64}\z/', $hex) === 1) {
            $bytes = hex2bin($hex);
            if ($bytes !== false) {
                self::$keys->offsetSet($configuration, $bytes);
            }
        }
    }

    /** @internal */
    public static function isConfigured(SeablastConfiguration $configuration): bool
    {
        return isset(self::$keys[$configuration]);
    }

    /** @internal */
    public static function sign(SeablastConfiguration $configuration, string $data): string
    {
        if (!isset(self::$keys[$configuration])) {
            throw new \LogicException('Email login code secret is unavailable.');
        }
        return hash_hmac('sha256', $data, self::$keys[$configuration]);
    }
}
