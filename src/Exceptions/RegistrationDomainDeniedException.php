<?php

declare(strict_types=1);

namespace Seablast\Auth\Exceptions;

use RuntimeException;

final class RegistrationDomainDeniedException extends RuntimeException
{
    public const USER_MESSAGE = 'Tato e-mailová doména není povolená pro nové účty.';

    public function __construct()
    {
        parent::__construct('This email domain is not allowed for new accounts.');
    }
}
