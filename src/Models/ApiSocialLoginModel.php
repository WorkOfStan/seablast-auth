<?php

declare(strict_types=1);

namespace Seablast\Auth\Models;

use GuzzleHttp\ClientInterface;
use Seablast\Auth\AuthConstant;
use Seablast\Auth\Exceptions\RegistrationDomainDeniedException;
use Seablast\Auth\IdentityManager;
use Seablast\Seablast\Apis\GenericRestApiJsonModel;
use Seablast\Seablast\SeablastConfiguration;
use Seablast\Seablast\SeablastConstant;
use Seablast\Seablast\Superglobals;
use stdClass;
use Tracy\Debugger;
use Tracy\ILogger;
use Webmozart\Assert\Assert;

/**
 * API receives social token and retrieves email, supporting multiple providers.
 *
 * The login overrides the current login.
 * If the login fails, for other reason than mismatch CSRF, user is logged out.
 */
class ApiSocialLoginModel extends GenericRestApiJsonModel
{
    use \Nette\SmartObject;

    /** @var IdentityManager */
    protected $identity;
    /** @var ClientInterface|null */
    private $socialClient;

    /** @var object|null */
    protected $socialProvider = null;

    /**
     * @param SeablastConfiguration $configuration
     * @param Superglobals $superglobals
     * @param ClientInterface|null $socialClient Optional HTTP client for provider requests.
     */
    public function __construct(
        SeablastConfiguration $configuration,
        Superglobals $superglobals,
        ?ClientInterface $socialClient = null
    ) {
        $this->socialClient = $socialClient;
        parent::__construct($configuration, $superglobals);
    }

    /**
     * Process the input by invoking partial calculations.
     *
     * @return void
     * @throws \Exception
     */
    private function executeBusinessLogic(): void
    {
        if ($this->superglobals->server['REQUEST_METHOD'] !== 'POST') {
            $this->httpCode = 405;
            $this->message = 'Invalid request method';
            Debugger::log(
                'Invalid HTTP request method: ' . (string) print_r($this->superglobals->server['REQUEST_METHOD'], true),
                ILogger::WARNING
            );
            return;
        }

        $authToken = $this->data->authToken ?? null;
        $provider = $this->data->provider ?? null;

        if (empty($authToken) || !is_string($authToken)) {
            $this->httpCode = 401;
            $this->message = 'Missing or invalid auth token';
            return;
        }

        if (empty($provider) || !is_string($provider)) {
            $this->httpCode = 401;
            $this->message = 'Missing provider';
            return;
        }

        switch ($provider) {
            case 'google':
                $this->socialProvider = new SocialLoginGoogle($this->configuration, $this->socialClient);
                break;
            case 'facebook':
                $this->socialProvider = new SocialLoginFacebook($this->configuration, $this->socialClient);
                break;
            default:
                $this->httpCode = 401;
                $this->message = 'Unsupported provider';
                return;
        }
        $payload = $this->socialProvider->authTokenToPayload($authToken);
        $this->processPayloadEmail($payload, 'Login successful - ' . $provider);
    }

    /**
     * Return the knowledge calculated in this model.
     *
     * @return stdClass
     */
    public function knowledge(): stdClass
    {
        /** @var \stdClass $result */
        $result = parent::knowledge();
        if ($result->httpCode >= 400) {
            // Error state means that further processing is not desired
            return $result;
        }
        Assert::propertyExists($result, 'rest');
        Assert::isInstanceOf($result->rest, \stdClass::class); // and `rest` is an object
        try {
            $this->identity = new IdentityManager($this->configuration->mysqli());
            $this->identity->setTablePrefix($this->configuration->dbmsTablePrefix());
            $this->identity->setCookiePath(
                $this->configuration->getString(SeablastConstant::SB_SESSION_SET_COOKIE_PARAMS_PATH)
            );
            if ($this->configuration->exists(AuthConstant::REGISTRATION_ALLOWED_EMAIL_DOMAINS)) {
                $this->identity->setRegistrationAllowedEmailDomains(
                    $this->configuration->getArrayString(AuthConstant::REGISTRATION_ALLOWED_EMAIL_DOMAINS)
                );
            }
            $this->identity->setRememberMeCookieEnabled(
                $this->configuration->flag->status(AuthConstant::FLAG_REMEMBER_ME_COOKIE)
            );
            // Business logic starts here
            // If logged in, log out first
            if ($this->identity->isAuthenticated()) {
                $this->identity->logout();
            }

            $this->executeBusinessLogic();
        } catch (RegistrationDomainDeniedException $exception) {
            $result->rest->code = 'registration_domain_denied';
            $this->httpCode = 403;
            $this->message = $exception->getMessage();
        } catch (\Exception $e) {
            $this->httpCode = 500;
            $this->message = 'Unexpected server error';
            Debugger::log('ApiSocialLoginModel failed: ' . get_class($e), ILogger::ERROR);
        }

        $result->rest->message = $this->message;
        $result->httpCode = $this->httpCode;
        if ($this->httpCode === 200) {
            $result->rest->success = 'ok';
        }
        return $result;
    }

    /**
     * Arrange login based on $payload['email'] which should contain the user's email.
     *
     * @param array<mixed>|false|null $payload
     * @param string $okMessage
     * @return void
     */
    private function processPayloadEmail($payload, string $okMessage): void
    {
        $this->message = 'Internal login failed';
        $this->httpCode = 500;
        if ($payload === null || $payload === false) {
            Debugger::barDump('Invalid social login ID token');
            Debugger::log('Invalid social login ID token.', ILogger::ERROR);
            $this->message = 'Invalid ID token';
            $this->httpCode = 403;
            return;
        } elseif (!isset($payload['email']) || empty($payload['email'])) {
            Debugger::barDump('Missing email for social login ID token');
            Debugger::log('Missing email for social login ID token.', ILogger::ERROR);
            $this->message = 'Missing email for ID token';
            $this->httpCode = 401;
            return;
        }
        Assert::string($payload['email']);
        $this->identity->loginWithTrustedEmail($payload['email']);
        if ($this->identity->isAuthenticated()) {
            $this->message = $okMessage;
            $this->httpCode = 200;
        }
    }
}
