<?php

declare(strict_types=1);

namespace Seablast\Auth;

use DateTime;
use Seablast\Auth\Exceptions\DbmsException;
use Seablast\Auth\Exceptions\RegistrationDomainDeniedException;
use Seablast\Auth\Exceptions\UserException;
use Seablast\Interfaces\IdentityManagerInterface;
use Tracy\Debugger;
use Tracy\ILogger;
use Webmozart\Assert\Assert;

/**
 * IdentityManager class manages user authentication and session handling.
 * Uses MySQLi for database access.
 *
 * Inject a table prefix with setTablePrefix() when the application uses prefixed auth tables.
 *
 * Sets the 'sbRememberMe' cookie when Remember Me is enabled and the request is HTTPS.
 *
 * Note: Timestamps and Timezones: Ensure that your PHP and MySQL timezones are properly set,
 * as the code uses CURRENT_TIMESTAMP for time-related operations.
 * TODO: test intervals and refactor code
 * TODO: PDO as well as MySQLi.
 */
class IdentityManager implements IdentityManagerInterface
{
    use \Nette\SmartObject;
    use EmailCodeRequests;
    use PreparedQueries;

    private const TOKEN_HASH_ALGORITHM = 'sha256';

    /** @var string Cookie path that may be injected. */
    private $cookiePath = '';
    /** @var string User email. */
    private $email;
    /** @var ?bool Flag indicating if the user trying to authenticate is a new user. */
    private $isNewUser = null;
    /** @var \mysqli Database connection. */
    private $mysqli;
    /** @var string[]|null Exact domains allowed to register, or null for open registration. */
    private $registrationAllowedEmailDomains = null;
    /** @var bool Flag indicating whether the Remember Me cookie can be created and read. */
    private $rememberMeCookieEnabled = true;
    /** @var int Role ID of the user. */
    private $roleId;
    /** @var string Table prefix for SQL queries. */
    private $tablePrefix = '';
    /** @var int User ID. */
    private $userId;

    /**
     * Constructor for IdentityManager.
     *
     * @param \mysqli $mysqli Database management system to use.
     */
    public function __construct(\mysqli $mysqli)
    {
        $this->mysqli = $mysqli;
    }

    /**
     * Checks a validated email before starting a login. Previously activated accounts can sign in.
     *
     * @throws RegistrationDomainDeniedException
     */
    public function assertRegistrationAllowed(string $email): void
    {
        if ($this->isRegistrationDomainAllowed($email)) {
            return;
        }
        // For a domain outside the allowlist, require a previous successful sign-in for this email.
        // A pending account has a NULL last_login and still needs an allowed domain to register.
        if (
            !$this->rowExists(
                "SELECT 1 FROM `{$this->tablePrefix}users` WHERE email = ? AND last_login IS NOT NULL LIMIT 1",
                's',
                [$email]
            )
        ) {
            throw new RegistrationDomainDeniedException();
        }
    }

    /**
     * If email belongs to an existing user, isNewUser = false; otherwise INSERT new user and isNewUser = true.
     *
     * @param string $email
     * @return void
     */
    private function checkEmailOrCreateUser(string $email): void
    {
        // Validate email format. Throwing the generic InvalidArgumentException from Webmozart is acceptable
        // for now; tests can catch it specifically if desired.
        Assert::email($email);
        $this->assertRegistrationAllowed($email);
        // remove never-logged-in users older than 15 minutes (could be triggered by cron instead)
        $this->executeWriteQuery(
            "DELETE u FROM `{$this->tablePrefix}users` AS u WHERE u.last_login IS NULL"
            . " AND u.email <> ?"
            . " AND u.created < (CURRENT_TIMESTAMP - INTERVAL 15 MINUTE)"
            . " AND NOT EXISTS (SELECT 1 FROM `{$this->tablePrefix}session_user` AS su"
            . " WHERE su.user_id = u.id LIMIT 1);",
            's',
            [$email]
        );
        // Validate existence of the user or create it
        // Check for a matching email before inserting a new user.
        // rowExists stops after the first match.
        $exists = $this->rowExists(
            "SELECT 1 FROM `{$this->tablePrefix}users` WHERE email = ? LIMIT 1",
            's',
            [$email]
        );
        if (!$exists) {
            $stmt = $this->executeStatement(
                "INSERT INTO `{$this->tablePrefix}users` (email, created) VALUES (?, CURRENT_TIMESTAMP)",
                's',
                [$email]
            );
            // Note: If the number is greater than maximal int value, mysqli_insert_id() will return a string.
            $this->userId = (int) $stmt->insert_id;
            $stmt->close();
            $this->isNewUser = true;
        } else {
            $this->isNewUser = false;
        }
    }

    /**
     * Both login methods lock the same email_token row before checking eligibility and consuming it.
     *
     * @param callable(): (array<string, scalar|null>|null) $lookup
     */
    private function consumeEmailRequest(callable $lookup, ?int $expectedUserId): bool
    {
        $this->executeTransactionCommand('START TRANSACTION');
        try {
            $row = $lookup();
            if (
                $row === null || ($expectedUserId !== null && (int) $row['user_id'] !== $expectedUserId)
                || ($row['last_login'] === null && !$this->isRegistrationDomainAllowed((string) $row['email']))
            ) {
                $this->executeTransactionCommand('ROLLBACK');
                return false;
            }
            // Token is one time only, including requests from different PHP sessions.
            $deleted = $this->executeWriteQuery(
                "DELETE FROM `{$this->tablePrefix}email_token` WHERE id = ? AND created > (NOW() - INTERVAL 15 MINUTE)",
                'i',
                [(int) $row['id']]
            );
            if ($deleted !== 1) {
                $this->executeTransactionCommand('ROLLBACK');
                return false;
            }
            // Update last_access by recording the successful login in the same transaction.
            $this->executeWriteQuery(
                "UPDATE `{$this->tablePrefix}users` SET last_login = CURRENT_TIMESTAMP WHERE id = ?",
                'i',
                [(int) $row['user_id']]
            );
            $tokens = $this->insertSessionTokens((int) $row['user_id']);
            foreach ([$_SESSION['sbSessionToken'] ?? null, $_COOKIE['sbRememberMe'] ?? null] as $oldToken) {
                if (is_string($oldToken)) {
                    $this->deleteSessionToken($oldToken);
                }
            }
            $this->executeTransactionCommand('COMMIT');
        } catch (\Throwable $exception) {
            $this->executeTransactionCommand('ROLLBACK');
            throw $exception;
        }
        $this->email = (string) $row['email'];
        $this->roleId = (int) $row['role_id'];
        $this->userId = (int) $row['user_id'];
        $this->publishSessionTokens($tokens, true);
        return true;
    }

    /**
     * Creates a session ID and a remember-me token.
     *
     * TODO consider inserting token type (short session, long Remember Me) for selective purge.
     *
     * @param int $userId The user's ID.
     */
    private function createSessionId(int $userId): void
    {
        $this->publishSessionTokens($this->insertSessionTokens($userId));
    }

    /**
     * Deletes a browser's authentication token without affecting its other devices.
     */
    private function deleteSessionToken(string $token): void
    {
        $this->executeWriteQuery(
            "DELETE FROM `{$this->tablePrefix}session_user` WHERE token = ?",
            's',
            [$this->hashToken($token)]
        );
    }

    /**
     * Checks if the Remember Me cookie matches.
     *
     * @param array<string> $cookie The array of cookies.
     * @return bool True if remembered, false otherwise.
     */
    public function doYouRememberMe(array $cookie): bool
    {
        if (!$this->rememberMeCookieEnabled) {
            return false;
        }
        // Check if the "Remember Me" cookie exists
        if (!isset($cookie['sbRememberMe'])) {
            return false;
        }
        // Ignore Remember Me cookie, if not over HTTPS
        if (!$this->isHttps($_SERVER)) {
            return false;
        }
        // Retrieve the token from the cookie
        $userId = $this->getUserForSessionId($cookie['sbRememberMe'], 30);
        if (is_null($userId)) {
            return false;
        }
        // delete the old cookie id from session_user as new one will be set in createSessionId anyway
        $this->executeWriteQuery(
            "DELETE FROM `{$this->tablePrefix}session_user` WHERE user_id = ? AND token = ?",
            'is',
            [$userId, $this->hashToken($cookie['sbRememberMe'])]
        );
        $this->createSessionId($userId); // incidentally also updates the RM cookie
        return true;
    }

    /** Execute a fixed transaction command on the same connection as the prepared statements. */
    private function executeTransactionCommand(string $query): void
    {
        if ($this->mysqli->query($query) !== true) {
            throw new DbmsException($this->mysqli->errno . ': ' . $this->mysqli->error);
        }
    }

    /**
     * Execute a write and capture its affected row count before closing the statement.
     *
     * @param array<int, int|string|null> $values
     */
    private function executeWriteQuery(string $query, string $types, array $values): int
    {
        $stmt = $this->executeStatement($query, $types, $values);
        $affected = (int) $stmt->affected_rows;
        $stmt->close();
        return $affected;
    }

    /**
     * Read both credentials through the same primary-key lock. Locking by two different unique indexes
     * can deadlock when the winner deletes the row and needs the other index entry.
     *
     * @return array<string, scalar|null>|null
     */
    private function fetchEmailRequest(string $credential, bool $lock, bool $byCode): ?array
    {
        $column = $byCode ? 'code_request_id' : 'token';
        $table = "`{$this->tablePrefix}email_token`";
        $fields = $byCode ? 'et.code_hash, et.code_failed_attempts,' : '';
        $predicate = $byCode ? ' AND et.code_hash IS NOT NULL AND et.code_failed_attempts < 5' : '';
        $index = '';
        $types = 's';
        $values = [$credential];
        if ($lock) {
            $candidate = $this->fetchFirstRow("SELECT id FROM $table WHERE $column = ?", 's', $values);
            if ($candidate === null) {
                return null;
            }
            $index = ' FORCE INDEX (PRIMARY)';
            $predicate .= ' AND et.id = ?';
            $types .= 'i';
            $values[] = (int) $candidate['id'];
        }
        return $this->fetchFirstRow(
            "SELECT et.id, $fields u.id AS user_id, u.email, u.role_id, u.last_login,"
            . " UNIX_TIMESTAMP(et.created) + 900 AS expires_at"
            . " FROM $table et$index JOIN `{$this->tablePrefix}users` u ON u.email = et.email"
            . " WHERE et.$column = ?$predicate AND et.created > NOW() - INTERVAL 15 MINUTE LIMIT 1"
            . ($lock ? ' FOR UPDATE' : ''),
            $types,
            $values
        );
    }

    /**
     * Reads a valid email token, optionally locking it until the transaction ends.
     *
     * @return array<string, scalar|null>|null
     */
    private function fetchEmailToken(string $token, bool $lock = false): ?array
    {
        return $this->fetchEmailRequest($this->hashToken($token), $lock, false);
    }

    /**
     * Fetches the row from a prepared lookup that returns at most one match.
     *
     * @param string $query SQL query string.
     * @param array<int, int|string|null> $values
     * @return array<string, scalar|null>|null Associative array of the row or null if no rows.
     * @throws DbmsException on database statement error
     */
    private function fetchFirstRow(string $query, string $types, array $values): ?array
    {
        return $this->fetchRows($query, $types, $values)[0] ?? null;
    }

    /**
     * Generates a unique token for user sessions or actions.
     *
     * TODO next phase - use a CSRF token method.
     *
     * @return string A hexadecimal token string.
     */
    private function generateToken(): string
    {
        return bin2hex(random_bytes(16));
    }

    /**
     * Retrieves the email of the currently authenticated user.
     *
     * @return string The user's email address.
     * @throws UserException If the email has not been set.
     */
    public function getEmail(): string
    {
        if (empty($this->email)) {
            throw new UserException('You should first check the existence of User.');
        }
        return $this->email;
    }

    /**
     * Retrieves the list of groups the user belongs to. It may be empty.
     *
     * Implementation of Seablast\Seablast\IdentityManagerInterface.
     *
     * @return array<int> An array of group IDs.
     */
    public function getGroups(): array
    {
        $groups = new GroupManager($this->mysqli, $this->userId, $this->tablePrefix);
        return $groups->getGroupsByUserId();
    }

    /**
     * Inspects an email login token without consuming it or changing authentication state.
     *
     * @return array{userId: int, email: string, expiresAt: int}|null
     */
    public function getIdentityForEmailToken(string $token): ?array
    {
        $row = $this->fetchEmailToken($token);
        return $row === null ? null : [
            'userId' => (int) $row['user_id'],
            'email' => (string) $row['email'],
            'expiresAt' => (int) $row['expires_at'],
        ];
    }

    /**
     * Retrieves the role ID of the authenticated user.
     *
     * Implementation of Seablast\Seablast\IdentityManagerInterface.
     *
     * @return int The role ID.
     * @throws UserException If the role ID has not been set.
     */
    public function getRoleId(): int
    {
        if (empty($this->roleId)) {
            throw new UserException('You should first check the existence of User.'); // TODO check it really here?
        }
        return $this->roleId;
    }

    /**
     * Determines if the user with the given session token exists and is not older than specified days.
     *
     * @param string $sessionToken Session token to validate.
     * @param int $days Number of days the token should be considered valid.
     * @return ?int User ID if valid, null otherwise.
     */
    private function getUserForSessionId(string $sessionToken, int $days = 1): ?int
    {
        $sessionTokenHash = $this->hashToken($sessionToken);
        // Calculate $days from now in PHP instead of `NOW() - INTERVAL` in order to cache the SQL responses
        $oneDayTillNow = new DateTime('-' . $days . ' day');
        // Regardless of rounding up, reset minutes (and seconds) to 0
        $oneDayTillNow->setTime((int) $oneDayTillNow->format('H'), 0, 0);
        $pastDate = $oneDayTillNow->format('Y-m-d H:i:s');
        Debugger::barDump($pastDate, 'Past date'); // debug
        $row = $this->fetchFirstRow(
            "SELECT user_id, updated FROM `{$this->tablePrefix}session_user` WHERE token = ? AND updated > ? LIMIT 1",
            'ss',
            [$sessionTokenHash, $pastDate]
        );
        if (is_null($row)) {
            return null;
        }
        $userId = (int) $row['user_id'];
        // Set the query-log user immediately after resolving `user_id`, before refreshing `session_user.updated`
        $setQueryLogUser = [$this->mysqli, 'setUser'];
        if (is_callable($setQueryLogUser)) {
            call_user_func($setQueryLogUser, $userId);
        }
        // Update last access when the saved timestamp is stale enough.
        Debugger::barDump($row, 'User for session'); // debug
        $fiveMinutesAgo = date('Y-m-d H:i:s', time() - 300);
        if ((string) $row['updated'] < $fiveMinutesAgo) {
            $this->executeWriteQuery(
                "UPDATE `{$this->tablePrefix}session_user` SET updated = CURRENT_TIMESTAMP WHERE token = ?",
                's',
                [$sessionTokenHash]
            );
        } else {
            Debugger::barDump('No session update as younger than 5 minutes');
        }
        return $userId;
    }

    /**
     * Retrieves the user ID of the authenticated user.
     *
     * Implementation of Seablast\Seablast\IdentityManagerInterface.
     *
     * @return int The user ID.
     * @throws UserException If the user ID has not been set.
     */
    public function getUserId(): int
    {
        if (empty($this->userId)) {
            throw new UserException('You should first check the existence of User.');
        }
        return $this->userId;
    }

    /**
     * Hashes a bearer token before it is stored or looked up in the database.
     *
     * @param string $token
     * @return string
     */
    private function hashToken(string $token): string
    {
        return hash(self::TOKEN_HASH_ALGORITHM, $token);
    }

    /**
     * Inserts authentication tokens without changing the PHP session or browser cookies.
     *
     * @return array{sessionToken: string, rememberMeToken: string|null}
     */
    private function insertSessionTokens(int $userId): array
    {
        // Insert a short-lived session token and, when enabled over HTTPS, a long-lived Remember Me token.
        $sessionId = $this->generateToken();
        $tuple = '(?, ?, CURRENT_TIMESTAMP)';
        $tuples = [$tuple];
        $values = [$userId, $this->hashToken($sessionId)];
        $rememberMeToken = null;
        $shouldCreateRememberMe = $this->rememberMeCookieEnabled && $this->isHttps($_SERVER);
        if ($shouldCreateRememberMe) {
            $rememberMeToken = $this->generateToken();
            $tuples[] = $tuple;
            $values[] = $userId;
            $values[] = $this->hashToken($rememberMeToken);
        }
        $this->executeWriteQuery(
            "INSERT INTO `{$this->tablePrefix}session_user` (user_id, token, updated) VALUES "
            . implode(', ', $tuples),
            str_repeat('is', count($tuples)),
            $values
        );
        return ['sessionToken' => $sessionId, 'rememberMeToken' => $rememberMeToken];
    }

    /**
     * Determines if the user is authenticated by checking the session.
     *
     * Implementation of Seablast\Seablast\IdentityManagerInterface.
     *
     * @return bool True if authenticated, false otherwise.
     */
    public function isAuthenticated(): bool
    {
        $sessionId = $_SESSION['sbSessionToken'] ?? null;
        // The authentication token expires after approximately one day of inactivity
        // (default #2 parameter of getUserForSessionId method is 1 day),
        // but the PHP session may end sooner due to its cookie lifetime or garbage collection
        // (limited by session.gc_maxlifetime which is set by SeablastConstant::SB_SESSION_SET_COOKIE_LIFETIME).
        $userId = is_string($sessionId) ? $this->getUserForSessionId($sessionId) : null;

        if ($userId === null) {
            // TODO doYouRememberMe?
            return false;
        }

        $this->populateUserById($userId);
        return true;
    }

    /**
     * Checks whether the current request was made using HTTPS.
     *
     * This function supports detection of HTTPS in both Apache and Nginx environments,
     * including setups behind reverse proxies or load balancers (e.g., Nginx, Cloudflare),
     * by inspecting common server variables and headers.
     *
     * For maximum security when behind a proxy, you can pass a list of trusted proxy IPs
     * to avoid spoofed headers like X-Forwarded-Proto.
     *
     * @param array<mixed> $server The $_SERVER array or a custom equivalent.
     * @param array<string> $trustedProxies (optional) Array of trusted proxy IP addresses.
     *                               When specified, proxy-related headers are trusted
     *                               only if the request comes from one of these IPs.
     *
     * @return bool True if the request was made via HTTPS, false otherwise.
     *
     * @example
     * isHttps($_SERVER); // Basic usage
     * isHttps($_SERVER, ['192.168.1.1']); // Usage with trusted proxies
     */
    private function isHttps(array $server, array $trustedProxies = []): bool
    {
        $clientIp = $server['REMOTE_ADDR'] ?? '';

        $proxyHeaders = (
            (!empty($server['HTTP_X_FORWARDED_PROTO']) && is_string($server['HTTP_X_FORWARDED_PROTO'])
                && strtolower($server['HTTP_X_FORWARDED_PROTO']) === 'https') ||
            (!empty($server['HTTP_X_FORWARDED_SSL']) && is_string($server['HTTP_X_FORWARDED_SSL'])
                && strtolower($server['HTTP_X_FORWARDED_SSL']) === 'on')
            );

        return
            (!empty($server['HTTPS']) && is_string($server['HTTPS']) && strtolower($server['HTTPS']) === 'on') ||
            (!empty($server['REQUEST_SCHEME']) && is_string($server['REQUEST_SCHEME'])
                && strtolower($server['REQUEST_SCHEME']) === 'https') ||
            (!empty($server['SERVER_PORT']) && $server['SERVER_PORT'] === '443') ||
            ($proxyHeaders && in_array($clientIp, $trustedProxies, true));
    }

    /**
     * Checks whether a login email was requested recently enough to throttle another email.
     *
     * @param string $email
     * @param int $seconds
     * @return bool
     */
    public function isLoginEmailRecentlyRequested(string $email, int $seconds = 120): bool
    {
        Assert::email($email);
        $seconds = max(1, $seconds);
        return $this->rowExists(
            "SELECT 1 FROM `{$this->tablePrefix}email_token` WHERE email = ?"
            . " AND created > (NOW() - INTERVAL ? SECOND) LIMIT 1",
            'si',
            [$email, $seconds]
        );
    }

    /**
     * Determines if the current authentication attempt is for a new user.
     *
     * @return bool True if new user, false otherwise.
     * @throws UserException If called at an inappropriate time.
     */
    public function isNewUser(): bool
    {
        if (is_null($this->isNewUser)) {
            throw new UserException('isNewUser should not be called at this moment.');
        }
        return (bool) $this->isNewUser;
    }

    /**
     * Checks whether the email domain exactly matches an allowed registration domain, ignoring case.
     * A null allowlist permits registration from any domain.
     */
    private function isRegistrationDomainAllowed(string $email): bool
    {
        if ($this->registrationAllowedEmailDomains === null) {
            return true;
        }
        $separator = strrpos($email, '@');
        if ($separator === false) {
            return false;
        }
        $domain = substr($email, $separator + 1);
        foreach ($this->registrationAllowedEmailDomains as $allowedDomain) {
            if (strcasecmp($domain, $allowedDomain) === 0) {
                return true;
            }
        }
        return false;
    }

    /**
     * Consumes an email token and logs in; retained for backwards compatibility.
     * Use getIdentityForEmailToken() for inspection without side effects.
     *
     * ?? Check for sessionToken as well to force login to the same environment.
     *
     * @param string $emailToken Email token to validate.
     * @return bool True if the token is valid, false otherwise.
     */
    public function isTokenValid(string $emailToken): bool
    {
        return $this->loginWithEmailToken($emailToken);
    }

    /**
     * Logic for the user login. Validate email and return a token to be sent by email.
     *
     * @param string $email
     * @return string
     */
    public function login(string $email): string
    {
        $this->checkEmailOrCreateUser($email);
        $token = $this->generateToken();
        // Generate and store a token for this email
        $this->executeWriteQuery(
            "INSERT INTO `{$this->tablePrefix}email_token` (email, token, created) VALUES (?, ?, CURRENT_TIMESTAMP)",
            'ss',
            [$email, $this->hashToken($token)]
        );
        return $token;
    }

    /**
     * Atomically consumes a token and replaces only this browser's authentication.
     * Requires InnoDB tables and owns the database transaction.
     * The caller must enforce user consent, CSRF protection and PHP session ID renewal.
     */
    public function loginWithEmailToken(string $token, ?int $expectedUserId = null): bool
    {
        return $this->consumeEmailRequest(function () use ($token) {
            return $this->fetchEmailToken($token, true);
        }, $expectedUserId);
    }

    /**
     * Immediate login.
     *
     * If the email is trusted, e.g. the app got it through social login, just log in.
     * Requires InnoDB tables and owns the transaction that records the login and session.
     *
     * @param string $email
     * @return void
     */
    public function loginWithTrustedEmail(string $email): void
    {
        $this->checkEmailOrCreateUser($email);
        $this->populateUserByEmail($email);
    }

    /**
     * Logic to handle user logout.
     *
     * Redirection MUST be taken care of by the calling script.
     *
     * @return void
     */
    public function logout(): void
    {
        Assert::string($_SESSION['sbSessionToken']);
        // Delete through the helper so parameter binding and DB error handling stay consistent.
        $this->deleteSessionToken($_SESSION['sbSessionToken']);
        unset($_SESSION['sbSessionToken']);
        // TODO remove csrf tokens from this browser context.
        // Remove "Remember Me" cookie if it exists both from database and from cookies
        if (isset($_COOKIE['sbRememberMe'])) {
            Assert::string($_COOKIE['sbRememberMe']);
            // Delete the Remember Me token through the same path as the short session token.
            $this->deleteSessionToken($_COOKIE['sbRememberMe']);
            $this->setCookie('', time() - 3600);
        }
        // TODO make sure that Seablast knows, i.e. invalidate SB_ROLE_ID and USER_ID.
    }

    /**
     * Populates user attributes for user with the given email.
     *
     * Also creates a session.
     *
     * @param string $email
     * @return void
     * @throws UserException An existing user expected.
     */
    private function populateUserByEmail(string $email): void
    {
        $this->executeTransactionCommand('START TRANSACTION');
        try {
            $row = $this->fetchFirstRow(
                "SELECT id, role_id FROM `{$this->tablePrefix}users` WHERE email = ? LIMIT 1 FOR UPDATE",
                's',
                [$email]
            );
            if ($row === null) {
                throw new UserException('An existing user expected.');
            }
            $userId = (int) $row['id'];
            $this->executeWriteQuery(
                "UPDATE `{$this->tablePrefix}users` SET last_login = CURRENT_TIMESTAMP WHERE id = ?",
                'i',
                [$userId]
            );
            $tokens = $this->insertSessionTokens($userId);
            $this->executeTransactionCommand('COMMIT');
        } catch (\Throwable $exception) {
            $this->executeTransactionCommand('ROLLBACK');
            throw $exception;
        }
        $this->email = $email;
        $this->roleId = (int) $row['role_id'];
        $this->userId = $userId;
        $this->publishSessionTokens($tokens);
        Debugger::barDump(['email' => $this->email, 'roleId' => $this->roleId, 'userId' => $this->userId], 'User');
        //$this->dbms->query("UPDATE `{$this->tablePrefix}users` SET last_access = CURRENT_TIMESTAMP WHERE
        // email = '{$this->email}'");
    }

    /**
     * Populates user attributes for user with the given user_id.
     *
     * Doesn't create a session.
     *
     * @param int $userId
     * @return void
     * @throws UserException An existing user expected.
     */
    private function populateUserById(int $userId): void
    {
        $row = $this->fetchFirstRow(
            "SELECT email, role_id FROM `{$this->tablePrefix}users` WHERE id = ? LIMIT 1",
            'i',
            [$userId]
        );
        if (is_null($row)) {
            throw new UserException('An existing user expected.');
        }
        $this->email = (string) $row['email'];
        $this->roleId = (int) $row['role_id'];
        $this->userId = $userId;
        //$this->createSessionId($this->userId);
        Debugger::barDump(['email' => $this->email, 'roleId' => $this->roleId, 'userId' => $this->userId], 'User');
        //$this->dbms->query("UPDATE `{$this->tablePrefix}users` SET last_access = CURRENT_TIMESTAMP
        // WHERE email = '{$this->email}'");
    }

    /**
     * Publishes tokens only after their database transaction has committed.
     *
     * @param array{sessionToken: string, rememberMeToken: string|null} $tokens
     */
    private function publishSessionTokens(array $tokens, bool $clearOldRememberMe = false): void
    {
        $_SESSION['sbSessionToken'] = $tokens['sessionToken'];
        $rememberMeToken = $tokens['rememberMeToken'];
        // Create a long-lived relogin cookie which expires in 30 days (only for HTTPS)
        if ($rememberMeToken !== null) {
            $this->setCookie(
                $rememberMeToken,
                time() + 30 * 24 * 60 * 60 // expire time: days * hours * minutes * seconds
            );
        } elseif (!$this->rememberMeCookieEnabled) {
            Debugger::barDump('sbRememberMe cookie disabled');
        } else {
            Debugger::barDump('http => no sbRememberMe cookie');
        }
        if ($clearOldRememberMe && $rememberMeToken === null && isset($_COOKIE['sbRememberMe'])) {
            $this->setCookie('', time() - 3600);
        }
    }

    /**
     * Return true if the caller's query finds a row.
     *
     * The caller writes the complete SQL, including SELECT 1 and LIMIT 1. This method prepares the SQL
     * exactly as supplied, binds one result column, and calls fetch() once. It relies on the caller
     * to include both clauses and does not check for them.
     *
     * @param string $query For example, SELECT 1 FROM users WHERE email = ? LIMIT 1.
     * @param string $types One MySQLi bind_param type per placeholder, in query order.
     * @param array<int, int|string|null> $values Values for those placeholders, in the same order.
     */
    private function rowExists(string $query, string $types, array $values): bool
    {
        $stmt = $this->executeStatement($query, $types, $values);
        try {
            $match = null;
            if (!$stmt->bind_result($match)) {
                throw new DbmsException('Could not bind existence check result.');
            }
            $status = $stmt->fetch();
            if ($status === false) {
                throw new DbmsException('Could not fetch existence check result.');
            }
            return $status === true;
        } finally {
            $stmt->close();
        }
    }

    /**
     * Set cookie the same way for creation and deletion.
     *
     * @param string $value
     * @param int $time
     * @return void
     */
    private function setCookie(string $value, int $time): void
    {
        Debugger::barDump($this->cookiePath, 'setcookie - Cookie Path');
        if (PHP_VERSION_ID >= 70300) {
            $result = setcookie(
                'sbRememberMe',
                $value,
                [
                    'expires' => $time, // expire time: days * hours * minutes * seconds
                    'path' => $this->cookiePath, // defined, as '' may change (between /app and /app/user)
                    'domain' => '', // default cookie host
                    'secure' => true, // Set a long-lived cookie for HTTPS only
                    'httponly' => true,
                    'samesite' => 'Lax',
                ]
            );
        } else {
            $result = $this->setSameSiteCookieForLegacyPhp($value, $time);
        }
        if ($result === false) {
            Debugger::log('sbRememberMe cookie could not be set.', ILogger::ERROR);
        }
    }

    /**
     * Cookie path injection.
     *
     * As the default relative path '' may change (between /app and /app/user) causing cookie conflicts.
     *
     * @param string $cookiePath
     * @return void
     */
    public function setCookiePath(string $cookiePath): void
    {
        $this->cookiePath = $cookiePath;
        Debugger::barDump($this->cookiePath, 'Injected cookie path to IdentityManager');
    }

    /**
     * Limit new accounts to these exact domains. An empty list closes registration.
     *
     * @param string[] $domains
     */
    public function setRegistrationAllowedEmailDomains(array $domains): void
    {
        foreach ($domains as $domain) {
            if (filter_var($domain, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME) === false) {
                throw new \InvalidArgumentException('Registration domains must be exact hostnames.');
            }
        }
        $this->registrationAllowedEmailDomains = $domains;
    }

    /**
     * Remember Me cookie feature flag injection.
     *
     * Defaults to true for backwards compatibility with direct IdentityManager users.
     *
     * @param bool $enabled
     * @return void
     */
    public function setRememberMeCookieEnabled(bool $enabled): void
    {
        $this->rememberMeCookieEnabled = $enabled;
    }

    /**
     * Emits a SameSite cookie header for PHP 7.2, which lacks the setcookie() options array.
     *
     * @param string $value
     * @param int $time
     * @return bool
     */
    private function setSameSiteCookieForLegacyPhp(string $value, int $time): bool
    {
        if (headers_sent()) {
            return false;
        }
        $cookie = [
            'sbRememberMe=' . rawurlencode($value),
            'Expires=' . gmdate('D, d M Y H:i:s T', $time),
            'Max-Age=' . max(0, $time - time()),
        ];
        if ($this->cookiePath !== '') {
            $cookie[] = 'Path=' . $this->cookiePath;
        }
        $cookie[] = 'Secure';
        $cookie[] = 'HttpOnly';
        $cookie[] = 'SameSite=Lax';
        header('Set-Cookie: ' . implode('; ', $cookie), false);
        return true;
    }

    /**
     * Table prefix injection.
     *
     * @param string $tablePrefix
     * @return void
     */
    public function setTablePrefix(string $tablePrefix): void
    {
        if (!preg_match('/\A[A-Za-z0-9_]*\z/', $tablePrefix)) {
            throw new \InvalidArgumentException('Database table prefix contains unsupported characters.');
        }
        $this->tablePrefix = $tablePrefix;
    }
}
