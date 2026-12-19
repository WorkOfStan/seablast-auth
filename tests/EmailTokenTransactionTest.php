<?php

declare(strict_types=1);

namespace Seablast\Auth\Tests;

use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\Response;
use Latte\Engine;
use Phinx\Db\Adapter\MysqlAdapter;
use Phinx\Db\Adapter\TablePrefixAdapter;
use PHPUnit\Framework\TestCase;
use Seablast\Auth\AuthConstant;
use Seablast\Auth\EmailLoginCode;
use Seablast\Auth\EmailLoginCodeSecret;
use Seablast\Auth\IdentityManager;
use Seablast\Auth\Models\ApiSocialLoginModel;
use Seablast\Auth\UserModel;
use Seablast\Seablast\SeablastConfiguration;
use Seablast\Seablast\SeablastConstant;
use Seablast\Seablast\SeablastSetup;
use Seablast\Seablast\Superglobals;
use stdClass;
use Symfony\Component\Security\Csrf\CsrfTokenManager;
use Tracy\Debugger;
use Tracy\ILogger;

class EmailTokenTransactionTest extends TestCase
{
    /** @var bool */
    private $codeTables = false;
    /** @var \mysqli */
    private $mysqli;
    /** @var array<mixed> */
    private $savedCookies;
    /** @var array<mixed> */
    private $savedServer;
    /** @var array<mixed> */
    private $savedSession;
    /** @var string */
    private $tablePrefix;
    /** @var IdentityManager */
    private $user;

    private function ageRequests(int $seconds): void
    {
        foreach (['email_token', 'email_login_rate_event'] as $table) {
            $this->assertTrue($this->mysqli->query("UPDATE `{$this->tablePrefix}{$table}`"
                . " SET created = created - INTERVAL $seconds SECOND"));
        }
    }

    private function codeConfiguration(): SeablastConfiguration
    {
        $this->codeTables = true;
        $setup = (new SeablastSetup())->getConfiguration();
        $setup->setString(SeablastConstant::SB_PHINX_ENVIRONMENT, 'testing');
        $columns = $this->mysqli->query("SHOW COLUMNS FROM `{$this->tablePrefix}email_token` LIKE 'code_hash'");
        $this->assertInstanceOf(\mysqli_result::class, $columns);
        if ($columns->num_rows === 0) {
            // Exercise the real upgrade on the isolated pre-migration copy in older testing databases.
            require_once __DIR__ . '/../conf/db/migrations/20261219150000_add_email_login_codes.php';
            $adapter = new MysqlAdapter([
                'name' => $this->fetchRow('SELECT DATABASE() AS db')['db'],
                'table_prefix' => $this->tablePrefix,
            ]);
            $adapter->setSchemaTableName($this->tablePrefix . 'phinxlog');
            $adapter->setConnection($setup->pdo());
            $migration = new \AddEmailLoginCodes('testing', 20261219150000);
            $migration->setAdapter(new TablePrefixAdapter($adapter));
            $migration->change();
        } else {
            foreach (['email_login_rate_limit', 'email_login_rate_event'] as $name) {
                $this->assertTrue($this->mysqli->query("CREATE TABLE `{$this->tablePrefix}{$name}` LIKE `"
                    . $setup->dbmsTablePrefix() . $name . '`'));
            }
        }
        $config = $this->createConfiguration(null);
        $config->flag->activate(AuthConstant::FLAG_USE_EMAIL_LOGIN)->activate(AuthConstant::FLAG_USE_EMAIL_LOGIN_CODE);
        EmailLoginCodeSecret::configure($config, str_repeat('ac', 32));
        return $config;
    }

    /**
     * @param mixed[] $post
     * @param mixed[] $get
     */
    private function codeRequest(SeablastConfiguration $config, array $post, array $get = []): stdClass
    {
        $server = ['REQUEST_METHOD' => $post === [] ? 'GET' : 'POST'] + $this->codeServer();
        return (new UserModel($config, new Superglobals($get, $post, $server)))->knowledge();
    }

    /** @return array<string, string> */
    private function codeServer(): array
    {
        return [
            'HTTP_HOST' => 'app.example.test',
            'HTTPS' => 'on',
            'REMOTE_ADDR' => '192.0.2.1',
            'REQUEST_METHOD' => 'POST',
            'REQUEST_URI' => '/private?item=2',
        ];
    }

    /** @param string[]|null $domains */
    private function createConfiguration(?array $domains): SeablastConfiguration
    {
        $configuration = $this->getMockBuilder(SeablastConfiguration::class)
            ->onlyMethods(['dbmsTablePrefix', 'mysqli'])->getMock();
        $configuration->method('dbmsTablePrefix')->willReturn($this->tablePrefix);
        $configuration->method('mysqli')->willReturn($this->mysqli);
        $configure = require __DIR__ . '/../conf/app.conf.php';
        $this->assertIsCallable($configure);
        $configure($configuration);
        $configuration->setString(AuthConstant::USER_ROUTE, '/user')
            ->setString(AuthConstant::TEXT_EMAIL_LOGIN, 'Login: %URL%')
            ->setString(AuthConstant::TEXT_EMAIL_REGISTRATION, 'Registration: %URL%')
            ->setString(SeablastConstant::SB_APP_ROOT_ABSOLUTE_URL, 'https://app.example.test')
            ->setString(SeablastConstant::SB_SESSION_SET_COOKIE_PARAMS_PATH, '/');
        $configuration->flag->deactivate(AuthConstant::FLAG_REMEMBER_ME_COOKIE)
            ->deactivate(SeablastConstant::USER_MAIL_ENABLED);
        if ($domains !== null) {
            $configuration->setArrayString(AuthConstant::REGISTRATION_ALLOWED_EMAIL_DOMAINS, $domains);
        }
        return $configuration;
    }

    /** @return array{email: string, id: int, token: string} */
    private function createLogin(): array
    {
        $email = 'confirmation-' . bin2hex(random_bytes(8)) . '@example.test';
        $token = $this->user->login($email);
        $identity = $this->user->getIdentityForEmailToken($token);
        $this->assertIsArray($identity);
        return ['email' => $email, 'id' => $identity['userId'], 'token' => $token];
    }

    /** @return array<string, mixed> */
    private function fetchRow(string $sql): array
    {
        $result = $this->mysqli->query($sql);
        $this->assertInstanceOf(\mysqli_result::class, $result);
        $row = $result->fetch_assoc();
        $this->assertIsArray($row);
        return $row;
    }

    private function requestLoginEmail(SeablastConfiguration $configuration, string $email): stdClass
    {
        $configuration->flag->activate(AuthConstant::FLAG_USE_EMAIL_LOGIN);
        return (new UserModel($configuration, new Superglobals([], [
            'csrfToken' => (new CsrfTokenManager())->getToken('sb_json')->getValue(),
            'email' => $email,
        ], ['REQUEST_METHOD' => 'POST'])))->knowledge();
    }

    /** @param string[] $domains */
    private function requestSocialLogin(string $provider, string $email, array $domains): stdClass
    {
        $configuration = $this->createConfiguration($domains);
        $configuration->setString(AuthConstant::FACEBOOK_APP_ID, 'test-app')
            ->setString(AuthConstant::FACEBOOK_APP_SECRET, 'test-secret')
            ->setString(AuthConstant::GOOGLE_CLIENT_ID, 'test-client')
            ->setString(SeablastConstant::JSON_INPUT, (string) json_encode([
                'authToken' => 'test-token',
                'csrfToken' => (new CsrfTokenManager())->getToken('sb_json')->getValue(),
                'provider' => $provider,
            ]));
        $responses = $provider === 'google' ? [
            new Response(200, [], (string) json_encode([
                'aud' => 'test-client',
                'email' => $email,
                'email_verified' => 'true',
                'exp' => time() + 300,
                'iss' => 'accounts.google.com',
            ])),
        ] : [
            new Response(200, [], '{"data":{"app_id":"test-app","is_valid":true}}'),
            new Response(200, [], (string) json_encode(['email' => $email, 'id' => 'test-user'])),
        ];
        $client = new Client(['handler' => HandlerStack::create(new MockHandler($responses))]);
        $superglobals = new Superglobals([], [], ['REQUEST_METHOD' => 'POST']);
        $model = new ApiSocialLoginModel($configuration, $superglobals, $client);
        return $model->knowledge();
    }

    /**
     * @param array<int, array<string, int|string>> $jobs
     * @return string[]
     */
    private function runConcurrentRequests(array $jobs): array
    {
        if (!function_exists('proc_open')) {
            $this->markTestSkipped('Concurrent login test requires proc_open.');
        }
        $program = <<<'PHP'
require 'vendor/autoload.php';
define('APP_DIR', getcwd());
$configuration = (new \Seablast\Seablast\SeablastSetup())->getConfiguration();
$configuration->setString(\Seablast\Seablast\SeablastConstant::SB_PHINX_ENVIRONMENT, 'testing');
$user = new \Seablast\Auth\IdentityManager($configuration->mysqli());
$request = json_decode(stream_get_contents(STDIN), true);
if (is_array($request) === false || is_string($request['prefix']) === false) { exit(2); }
$user->setTablePrefix($request['prefix']);
$user->setRememberMeCookieEnabled(false);
if (isset($request['token'])) {
    echo $user->loginWithEmailToken($request['token']) ? 'accepted' : 'rejected';
    exit;
}
$cfg = new \Seablast\Seablast\SeablastConfiguration();
(require 'conf/app.conf.php')($cfg);
$cfg->flag->activate(\Seablast\Auth\AuthConstant::FLAG_USE_EMAIL_LOGIN)
    ->activate(\Seablast\Auth\AuthConstant::FLAG_USE_EMAIL_LOGIN_CODE);
\Seablast\Auth\EmailLoginCodeSecret::configure($cfg, str_repeat('ac', 32));
$codes = \Seablast\Auth\EmailLoginCode::forRequest($cfg, ['HTTPS' => 'on', 'HTTP_HOST' => 'app.example.test']);
if (isset($request['proof'])) {
    echo $user->loginWithEmailCode($codes, $request['id'], 'id', $request['proof'], $request['userId'])
        ? 'accepted' : 'rejected';
} else {
    echo $user->verifyEmailCode($codes, $request['id'], null, 'id') === null ? 'rejected' : 'accepted';
}
PHP;
        $processes = [];
        for ($i = 0; $i < 2; ++$i) {
            $pipes = [];
            $process = proc_open(escapeshellarg(PHP_BINARY) . ' -d xdebug.mode=off -r ' . escapeshellarg($program), [
                0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w'],
            ], $pipes, dirname(__DIR__), null, ['bypass_shell' => true]);
            $this->assertIsResource($process);
            $processes[] = [$process, $pipes];
        }
        $results = [];
        try {
            foreach ($processes as $index => [$process, $pipes]) {
                $request = json_encode(['prefix' => $this->tablePrefix] + $jobs[$index]);
                $this->assertIsString($request);
                fwrite($pipes[0], $request);
                fclose($pipes[0]);
            }
            foreach ($processes as [$process, $pipes]) {
                $output = stream_get_contents($pipes[1]);
                $errors = stream_get_contents($pipes[2]);
                fclose($pipes[1]);
                fclose($pipes[2]);
                $this->assertSame(0, proc_close($process), (string) $errors);
                $this->assertIsString($output);
                $results[] = $output;
            }
        } finally {
            foreach ($processes as [$process, $pipes]) {
                foreach ($pipes as $pipe) {
                    if (is_resource($pipe)) {
                        fclose($pipe);
                    }
                }
                if (is_resource($process)) {
                    proc_terminate($process);
                    proc_close($process);
                }
            }
        }
        sort($results);
        return $results;
    }

    protected function setUp(): void
    {
        if (!defined('APP_DIR')) {
            define('APP_DIR', __DIR__ . '/..');
            Debugger::enable(Debugger::DEVELOPMENT, __DIR__ . '/../log');
        }
        $configuration = (new SeablastSetup())->getConfiguration();
        $configuration->setString(SeablastConstant::SB_PHINX_ENVIRONMENT, 'testing');
        $this->mysqli = $configuration->mysqli();
        $basePrefix = $configuration->dbmsTablePrefix();
        $this->tablePrefix = $basePrefix . 'confirmation_' . bin2hex(random_bytes(4)) . '_';
        foreach (['users', 'email_token', 'session_user'] as $table) {
            // isolated tables are created for testing
            $this->assertTrue($this->mysqli->query('CREATE TABLE `' . $this->tablePrefix . $table
                . '` LIKE `' . $basePrefix . $table . '`'));
        }
        $this->user = new IdentityManager($this->mysqli);
        $this->user->setTablePrefix($this->tablePrefix);
        $this->user->setRememberMeCookieEnabled(false);
        $this->savedSession = $_SESSION ?? [];
        $this->savedCookies = $_COOKIE;
        $this->savedServer = $_SERVER;
        $_SESSION = [];
        $_COOKIE = [];
        unset($_SERVER['HTTPS'], $_SERVER['REQUEST_SCHEME'], $_SERVER['HTTP_X_FORWARDED_PROTO']);
        $_SERVER['SERVER_PORT'] = '80';
    }

    protected function tearDown(): void
    {
        if ($this->codeTables) {
            foreach (['email_login_rate_event', 'email_login_rate_limit', 'phinxlog'] as $table) {
                $this->mysqli->query("DROP TABLE IF EXISTS `{$this->tablePrefix}{$table}`");
            }
        }
        foreach (['email_token', 'session_user', 'users'] as $table) {
            // isolated tables created for testing are dropped
            $this->mysqli->query('DROP TABLE `' . $this->tablePrefix . $table . '`');
        }
        $_COOKIE = $this->savedCookies;
        $_SERVER = $this->savedServer;
        $_SESSION = $this->savedSession;
    }

    public function testCodeAccountIpAndGlobalLimits(): void
    {
        $config = $this->codeConfiguration();
        $config->setInt(AuthConstant::EMAIL_CODE_REQUEST_ACCOUNT_LIMIT, 2)
            ->setInt(AuthConstant::EMAIL_CODE_REQUEST_IP_LIMIT, 2)
            ->setInt(AuthConstant::EMAIL_CODE_REQUEST_APP_LIMIT, 3)
            ->setInt(AuthConstant::EMAIL_CODE_FAILURE_ACCOUNT_LIMIT, 1)
            ->setInt(AuthConstant::EMAIL_CODE_FAILURE_IP_LIMIT, 1)
            ->setInt(AuthConstant::EMAIL_CODE_FAILURE_APP_LIMIT, 2);
        $first = EmailLoginCode::forRequest($config, $this->codeServer());
        $second = EmailLoginCode::forRequest($config, ['REMOTE_ADDR' => '192.0.2.2'] + $this->codeServer());
        $third = EmailLoginCode::forRequest($config, ['REMOTE_ADDR' => '192.0.2.3'] + $this->codeServer());
        $this->assertNotNull($first);
        $this->assertNotNull($second);
        $this->assertNotNull($third);
        $a = $this->user->issueEmailCode($first, 'alice@example.test');
        $this->assertNotNull($a);
        $this->assertNull($this->user->issueEmailCode($second, 'alice@example.test'));
        $this->assertNull($this->user->verifyEmailCode($first, $a['requestId'], null, 'id'));
        $this->ageRequests(121);
        $b = $this->user->issueEmailCode($first, 'ALICE@example.test');
        $this->assertNotNull($b);
        $this->assertNull($this->user->verifyEmailCode($second, $b['requestId'], $b['code'], 'id'));
        $this->ageRequests(121);
        $this->assertNull($this->user->issueEmailCode($second, 'alice@example.test'));
        $this->assertNull($this->user->issueEmailCode($first, 'bob@example.test'));
        $c = $this->user->issueEmailCode($second, 'bob@example.test');
        $this->assertNotNull($c);
        $this->assertNull($this->user->issueEmailCode($third, 'eve@example.test'));
        $this->assertNull($this->user->verifyEmailCode($first, $c['requestId'], $c['code'], 'id'));
        $this->assertNotNull($this->user->verifyEmailCode($second, $c['requestId'], $c['code'], 'id'));
        $this->assertNull($this->user->verifyEmailCode($second, null, null, 'id'));
        $this->assertNull($this->user->verifyEmailCode($third, $c['requestId'], $c['code'], 'id'));
        $this->ageRequests(1801);
        $this->assertNotNull($this->user->issueEmailCode($first, 'alice@example.test'));
        $this->assertEquals(1, $this->fetchRow(
            "SELECT COUNT(*) AS n FROM `{$this->tablePrefix}email_login_rate_event` WHERE operation = 'issue'"
        )['n']);
    }

    public function testCodeConfirmationUsesSessionAndOriginalReturnUrl(): void
    {
        $config = $this->codeConfiguration();
        $csrf = (new CsrfTokenManager())->getToken('sb_json')->getValue();
        $email = ['email' => 'login@example.test', 'csrfToken' => $csrf];
        $form = $this->codeRequest($config, $email);
        $id = $form->loginCodeRequest;
        $this->assertIsString($id);
        $this->assertSame($id, $this->codeRequest($config, $email)->loginCodeRequest);
        $this->assertSame($id, $this->codeRequest($config, [])->loginCodeRequest);
        $form->configuration = $config;
        $form->csrfToken = $csrf;
        $html = (new Engine())->renderToString(__DIR__ . '/../views/user-control.latte', (array) $form);
        $this->assertStringContainsString('autocomplete="one-time-code"', $html);
        $this->assertStringContainsString('name="loginCodeRequest"', $html);
        $this->assertStringNotContainsString('name="email"', $html);
        $codes = EmailLoginCode::forRequest($config, $this->codeServer());
        $this->assertNotNull($codes);
        // Substitute a known code hash in the isolated row to avoid sending mail or storing plaintext in the session.
        $hash = $codes->codeHash($id, '00127395');
        $this->assertTrue($this->mysqli->query("UPDATE `{$this->tablePrefix}email_token` SET code_hash = '$hash'"));
        $post = ['loginCode' => '0012 7395', 'loginCodeRequest' => $id, 'csrfToken' => $csrf];
        $config->flag->deactivate(AuthConstant::FLAG_USE_EMAIL_LOGIN_CODE);
        $this->assertFalse(isset($this->codeRequest($config, $post)->redirectionUrl));
        $this->assertFalse(isset($this->codeRequest($config, [])->loginCodeRequest));
        $config->flag->activate(AuthConstant::FLAG_USE_EMAIL_LOGIN_CODE);
        $this->assertFalse(isset($this->codeRequest($config, ['csrfToken' => 'invalid'] + $post)->redirectionUrl));
        $session = $_SESSION;
        $_SESSION = [];
        $otherCsrf = (new CsrfTokenManager())->getToken('sb_json')->getValue();
        $other = $this->codeRequest($config, ['csrfToken' => $otherCsrf] + $email);
        $this->assertNotSame($id, $other->loginCodeRequest);
        $this->assertSame($form->message, $other->message);
        $this->assertFalse(isset($this->codeRequest($config, ['csrfToken' => $otherCsrf] + $post)->redirectionUrl));
        $this->assertEquals(0, $this->fetchRow(
            "SELECT code_failed_attempts AS n FROM `{$this->tablePrefix}email_token`"
        )['n']);
        $_SESSION = $session;
        foreach (['cancel', 'confirm'] as $action) {
            $result = $this->codeRequest($config, $post);
            $this->assertSame(303, $result->httpCode);
            $this->assertIsString($result->redirectionUrl);
            $this->assertStringNotContainsString('00127395', serialize([$result, $_SESSION]));
            $this->assertStringNotContainsString('0012 7395', serialize([$result, $_SESSION]));
            $this->assertArrayNotHasKey('sbSessionToken', $_SESSION);
            $query = [];
            parse_str((string) parse_url($result->redirectionUrl, PHP_URL_QUERY), $query);
            $confirmation = $this->codeRequest($config, [], $query);
            $this->assertTrue($confirmation->showLoginConfirmation);
            $this->assertSame($email['email'], $confirmation->targetEmail);
            $before = session_id();
            $response = $this->codeRequest($config, $query + ['loginAction' => $action, 'csrfToken' => $csrf]);
            if ($action === 'cancel') {
                $this->assertArrayNotHasKey('sbSessionToken', $_SESSION);
                $this->assertSame($id, $this->codeRequest($config, [])->loginCodeRequest);
            } else {
                $this->assertSame('https://app.example.test/private?item=2', $response->redirectionUrl);
                $this->assertNotSame($before, session_id());
                $this->assertTrue($this->user->isAuthenticated());
                $this->assertEquals(0, $this->fetchRow(
                    "SELECT COUNT(*) AS n FROM `{$this->tablePrefix}email_token`"
                )['n']);
            }
        }
    }

    public function testCodeExpiresAndConfirmationRechecksDomainAndSecret(): void
    {
        $legacy = $this->createLogin();
        $config = $this->codeConfiguration();
        $this->assertTrue($this->user->loginWithEmailToken($legacy['token']));
        $this->user->logout();
        $codes = EmailLoginCode::forRequest($config, $this->codeServer());
        $this->assertNotNull($codes);
        $request = $this->user->issueEmailCode($codes, 'new@example.test');
        $this->assertNotNull($request);
        $id = $request['requestId'];
        $verified = $this->user->verifyEmailCode($codes, $id, $request['code'], 'session');
        $this->assertNotNull($verified);
        $proof = $verified['proof'];
        $this->assertNull($this->user->getIdentityForEmailCode($codes, $id, 'other', $proof));
        $this->user->setRegistrationAllowedEmailDomains(['other.test']);
        $this->assertFalse($this->user->loginWithEmailCode($codes, $id, 'session', $proof, $verified['userId']));
        $this->user->setRegistrationAllowedEmailDomains(['example.test']);
        EmailLoginCodeSecret::configure($config, str_repeat('db', 32));
        $this->assertNull($this->user->getIdentityForEmailCode($codes, $id, 'session', $proof));
        $this->assertNotNull($this->user->getIdentityForEmailToken($request['token']));
        EmailLoginCodeSecret::configure($config, str_repeat('ac', 32));
        $this->ageRequests(900);
        $this->assertNull($this->user->verifyEmailCode($codes, $id, $request['code'], 'session'));
        $this->assertFalse($this->user->loginWithEmailCode($codes, $id, 'session', $proof, $verified['userId']));
        $this->assertNull($this->user->getIdentityForEmailToken($request['token']));
    }

    public function testCodeFailuresDisableOnlyTheCode(): void
    {
        $config = $this->codeConfiguration();
        $codes = EmailLoginCode::forRequest($config, $this->codeServer());
        $this->assertNotNull($codes);
        $request = $this->user->issueEmailCode($codes, 'failure@example.test');
        $this->assertNotNull($request);
        $id = $request['requestId'];
        $wrong = $request['code'] === '00000000' ? '00000001' : '00000000';
        for ($i = 0; $i < 6; ++$i) {
            $this->assertNull($this->user->verifyEmailCode($codes, $id, $wrong, 'confirmation'));
        }
        $row = $this->fetchRow("SELECT * FROM `{$this->tablePrefix}email_token`");
        $this->assertNull($row['code_hash']);
        $this->assertEquals(5, $row['code_failed_attempts']);
        $this->assertNull($this->user->verifyEmailCode($codes, $id, $request['code'], 'confirmation'));
        $this->assertTrue($this->user->loginWithEmailToken($request['token']));
    }

    public function testCodeRateStorageFailureRollsBackIssuance(): void
    {
        $config = $this->codeConfiguration();
        $codes = EmailLoginCode::forRequest($config, $this->codeServer());
        $this->assertNotNull($codes);
        $this->assertTrue($this->mysqli->query(
            "ALTER TABLE `{$this->tablePrefix}email_login_rate_event` ADD required_value INT NOT NULL DEFAULT 0,"
            . " ADD UNIQUE (required_value)"
        ));
        $this->assertNotNull($this->user->issueEmailCode($codes, 'first@example.test'));
        $failed = false;
        try {
            $this->user->issueEmailCode($codes, 'second@example.test');
        } catch (\Throwable $exception) {
            $failed = true;
        }
        $this->assertTrue($failed);
        foreach (['email_token', 'users', 'email_login_rate_event'] as $table) {
            $this->assertEquals(1, $this->fetchRow("SELECT COUNT(*) AS n FROM `{$this->tablePrefix}{$table}`")['n']);
        }
    }

    public function testConcurrentCodeAndLinkShareOneConsumption(): void
    {
        $codes = EmailLoginCode::forRequest($this->codeConfiguration(), $this->codeServer());
        $this->assertNotNull($codes);
        $request = $this->user->issueEmailCode($codes, 'race@example.test');
        $this->assertNotNull($request);
        $id = $request['requestId'];
        $verified = $this->user->verifyEmailCode($codes, $id, $request['code'], 'id');
        $this->assertNotNull($verified);
        $results = $this->runConcurrentRequests([
            ['token' => $request['token']],
            ['id' => $id, 'proof' => $verified['proof'], 'userId' => $verified['userId']],
        ]);
        $this->assertSame(['accepted', 'rejected'], $results);
        $this->assertNull($this->user->getIdentityForEmailToken($request['token']));
        $this->assertEquals(1, $this->fetchRow(
            "SELECT COUNT(*) AS n FROM `{$this->tablePrefix}session_user`"
        )['n']);
    }

    public function testConcurrentConsumersCanOnlyUseTokenOnce(): void
    {
        $login = $this->createLogin();
        $job = ['token' => $login['token']];
        $this->assertSame(['accepted', 'rejected'], $this->runConcurrentRequests([$job, $job]));
        $this->assertNull($this->user->getIdentityForEmailToken($login['token']));
    }

    public function testConcurrentFailuresStopAtFive(): void
    {
        $codes = EmailLoginCode::forRequest($this->codeConfiguration(), $this->codeServer());
        $this->assertNotNull($codes);
        $request = $this->user->issueEmailCode($codes, 'failure-race@example.test');
        $this->assertNotNull($request);
        $job = ['id' => $request['requestId']];
        for ($i = 0; $i < 4; ++$i) {
            $this->assertNull($this->user->verifyEmailCode($codes, $request['requestId'], null, 'id'));
        }
        $this->assertSame(['rejected', 'rejected'], $this->runConcurrentRequests([$job, $job]));
        $row = $this->fetchRow("SELECT * FROM `{$this->tablePrefix}email_token`");
        $this->assertEquals(5, $row['code_failed_attempts']);
        $this->assertNull($row['code_hash']);
    }

    public function testDatabaseFailureRollsBackConsumptionAndKeepsOriginalAccount(): void
    {
        $original = $this->createLogin();
        $this->assertTrue($this->user->loginWithEmailToken($original['token']));
        $session = $_SESSION['sbSessionToken'];
        $target = $this->createLogin();
        $logger = Debugger::getLogger();
        Debugger::setLogger($this->createMock(ILogger::class));
        try {
            // Alter only the isolated fixture table to fail after token deletion and the last_login update.
            $this->assertTrue($this->mysqli->query(
                "ALTER TABLE `{$this->tablePrefix}session_user` DROP COLUMN updated"
            ));
            try {
                $this->user->loginWithEmailToken($target['token'], $target['id']);
                $this->fail('A failed session-token insert must abort login.');
            } catch (\Exception $exception) {
                $this->assertStringContainsString('updated', $exception->getMessage());
            }
        } finally {
            $this->assertTrue($this->mysqli->query("ALTER TABLE `{$this->tablePrefix}session_user`"
                . ' ADD COLUMN updated TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP'));
            Debugger::setLogger($logger);
        }
        $this->assertSame($session, $_SESSION['sbSessionToken']);
        $this->assertTrue($this->user->isAuthenticated());
        $this->assertSame($original['id'], $this->user->getUserId());
        $this->assertNotNull($this->user->getIdentityForEmailToken($target['token']));
        $row = $this->fetchRow("SELECT last_login FROM `{$this->tablePrefix}users` WHERE id = " . $target['id']);
        $this->assertNull($row['last_login']);
        $this->assertTrue($this->user->loginWithEmailToken($target['token'], $target['id']));
    }

    public function testEmailRegistrationUsesConfiguredDomains(): void
    {
        $configuration = $this->createConfiguration(['Company.test', 'partner.test']);
        foreach (['company.test.other.test', 'other-company.test', 'sub.company.test'] as $domain) {
            $result = $this->requestLoginEmail($configuration, 'new@' . $domain);
            $this->assertTrue($result->showLogin);
            $this->assertSame('Tato e-mailová doména není povolená pro nové účty.', $result->message);
        }
        foreach (['users', 'email_token'] as $table) {
            $rows = $this->mysqli->query("SELECT 1 FROM `{$this->tablePrefix}{$table}` LIMIT 1");
            $this->assertInstanceOf(\mysqli_result::class, $rows);
            $this->assertSame(0, $rows->num_rows);
        }
        $this->assertFalse($this->requestLoginEmail($configuration, 'new@COMPANY.TEST')->showLogin);
        $this->assertFalse($this->requestLoginEmail($configuration, 'new@partner.test')->showLogin);
        $this->assertFalse($this->requestLoginEmail($this->createConfiguration(null), 'new@other.test')->showLogin);
        $this->assertTrue($this->user->isLoginEmailRecentlyRequested('new@other.test'));
        $this->assertTrue($this->requestLoginEmail($this->createConfiguration([]), 'new@other.test')->showLogin);
    }

    public function testFailedSocialSessionDoesNotActivatePendingAccount(): void
    {
        $this->assertTrue($this->mysqli->query("ALTER TABLE `{$this->tablePrefix}session_user` DROP COLUMN updated"));
        $logger = Debugger::getLogger();
        Debugger::setLogger($this->createMock(ILogger::class));
        try {
            $email = 'new@company.test';
            $this->assertSame(500, $this->requestSocialLogin('google', $email, ['company.test'])->httpCode);
        } finally {
            Debugger::setLogger($logger);
        }
        $row = $this->fetchRow("SELECT last_login FROM `{$this->tablePrefix}users`");
        $this->assertNull($row['last_login']);
        $this->assertArrayNotHasKey('sbSessionToken', $_SESSION);
        $this->assertSame(403, $this->requestSocialLogin('google', $email, [])->httpCode);
    }

    public function testHttpsLoginCreatesNewRememberMeRecordsAfterSwitch(): void
    {
        $original = $this->createLogin();
        $this->assertTrue($this->user->loginWithEmailToken($original['token']));
        $_SERVER['HTTPS'] = 'on';
        $this->user->setRememberMeCookieEnabled(true);
        $target = $this->createLogin();
        $this->assertTrue($this->user->loginWithEmailToken($target['token'], $target['id']));
        $row = $this->fetchRow("SELECT COUNT(*) AS total FROM `{$this->tablePrefix}session_user` WHERE user_id = "
            . $target['id']);
        $this->assertEquals(2, $row['total']);
        $row = $this->fetchRow("SELECT COUNT(*) AS total FROM `{$this->tablePrefix}session_user` WHERE user_id = "
            . $original['id']);
        $this->assertEquals(0, $row['total']);
    }

    public function testInspectionDoesNotConsumeTokenOrRefreshItsLifetime(): void
    {
        $login = $this->createLogin();
        $this->mysqli->query("UPDATE `{$this->tablePrefix}email_token` SET created = NOW() - INTERVAL 14 MINUTE"
            . " WHERE email = '" . $this->mysqli->real_escape_string($login['email']) . "'");
        $first = $this->user->getIdentityForEmailToken($login['token']);
        $second = $this->user->getIdentityForEmailToken($login['token']);
        $this->assertSame($first, $second);
        $this->assertIsArray($first);
        $this->assertLessThanOrEqual(time() + 61, $first['expiresAt']);
        $this->assertFalse($this->user->isAuthenticated());
        $row = $this->fetchRow("SELECT last_login FROM `{$this->tablePrefix}users` WHERE id = " . $login['id']);
        $this->assertNull($row['last_login']);
        $this->mysqli->query("UPDATE `{$this->tablePrefix}email_token` SET created = NOW() - INTERVAL 16 MINUTE"
            . " WHERE email = '" . $this->mysqli->real_escape_string($login['email']) . "'");
        $this->assertNull($this->user->getIdentityForEmailToken($login['token']));
        $this->assertFalse($this->user->loginWithEmailToken($login['token']));
    }

    public function testPendingEmailRegistrationCannotFinishAfterRemovingDomain(): void
    {
        $this->user->setRegistrationAllowedEmailDomains(['example.test']);
        $pending = $this->createLogin();
        $activated = $this->createLogin();
        $this->assertTrue($this->user->loginWithEmailToken($activated['token'], $activated['id']));
        $nextLoginToken = $this->user->login($activated['email']);
        $this->user->setRegistrationAllowedEmailDomains([]);

        $this->assertFalse($this->user->loginWithEmailToken($pending['token'], $pending['id']));
        $this->assertNotNull($this->user->getIdentityForEmailToken($pending['token']));
        $this->assertSame($activated['id'], $this->user->getUserId());
        $this->assertTrue($this->user->loginWithEmailToken($nextLoginToken, $activated['id']));
        $this->assertNotSame('', $this->user->login($activated['email']));
    }

    public function testRecentLoginEmailRequests(): void
    {
        $email = 'throttle@example.test';
        $this->assertFalse($this->user->isLoginEmailRecentlyRequested($email));
        $this->user->login($email);
        $this->assertTrue($this->user->isNewUser());
        $this->user->login($email);
        $this->assertFalse($this->user->isNewUser());
        $this->assertTrue($this->user->isLoginEmailRecentlyRequested($email));
        $this->assertFalse($this->user->isLoginEmailRecentlyRequested('other@example.test'));
        $this->assertTrue($this->mysqli->query(
            "UPDATE `{$this->tablePrefix}email_token` SET created = NOW() - INTERVAL 10 MINUTE"
        ));
        $this->assertFalse($this->user->isLoginEmailRecentlyRequested($email));
        $this->assertTrue($this->user->isLoginEmailRecentlyRequested($email, 900));
    }

    public function testRecentLoginEmailRequestsThrowOnDatabaseFailure(): void
    {
        $this->user->setTablePrefix($this->tablePrefix . 'missing_');
        $this->expectException(\Exception::class);
        $this->expectExceptionMessage('email_token');
        $this->user->isLoginEmailRecentlyRequested('throttle@example.test');
    }

    public function testSocialRegistrationUsesProviderEmailDomain(): void
    {
        foreach (['google', 'facebook'] as $provider) {
            $email = $provider . '@company.test';
            $denied = $this->requestSocialLogin($provider, $email, ['other.test']);
            $this->assertSame(403, $denied->httpCode);
            $response = $denied->rest;
            $this->assertInstanceOf(stdClass::class, $response);
            $this->assertSame('This email domain is not allowed for new accounts.', $response->message);
            $this->assertSame('registration_domain_denied', $response->code);
            $this->assertFalse(property_exists($response, 'success'));
            $this->assertArrayNotHasKey('sbSessionToken', $_SESSION);
            $this->assertSame(200, $this->requestSocialLogin($provider, $email, ['COMPANY.test'])->httpCode);
            $this->assertArrayHasKey('sbSessionToken', $_SESSION);
            $this->assertSame(200, $this->requestSocialLogin($provider, $email, [])->httpCode);
            $this->user->logout();
        }
    }

    public function testSwitchRevokesOnlyBrowserTokensAndChecksExpectedUser(): void
    {
        $original = $this->createLogin();
        $this->assertTrue($this->user->loginWithEmailToken($original['token']));
        $oldSession = $_SESSION['sbSessionToken'];
        $oldRemember = bin2hex(random_bytes(16));
        $otherDevice = bin2hex(random_bytes(16));
        foreach ([$oldRemember, $otherDevice] as $token) {
            $this->mysqli->query("INSERT INTO `{$this->tablePrefix}session_user` (user_id, token, updated) VALUES ("
                . $original['id'] . ", '" . hash('sha256', $token) . "', NOW())");
        }
        $_COOKIE['sbRememberMe'] = $oldRemember;
        $target = $this->createLogin();
        $this->assertFalse($this->user->loginWithEmailToken($target['token'], $original['id']));
        $this->assertSame($oldSession, $_SESSION['sbSessionToken']);
        $this->assertNotNull($this->user->getIdentityForEmailToken($target['token']));
        $this->assertTrue($this->user->loginWithEmailToken($target['token'], $target['id']));
        $this->assertSame($target['id'], $this->user->getUserId());
        $this->assertNotSame($oldSession, $_SESSION['sbSessionToken']);
        $row = $this->fetchRow("SELECT COUNT(*) AS total FROM `{$this->tablePrefix}session_user` WHERE user_id = "
            . $original['id']);
        $this->assertEquals(1, $row['total']);
        $row = $this->fetchRow(
            "SELECT token FROM `{$this->tablePrefix}session_user` WHERE user_id = " . $original['id']
        );
        $this->assertSame(hash('sha256', $otherDevice), $row['token']);
        $this->assertNull($this->user->getIdentityForEmailToken($target['token']));
    }
}
