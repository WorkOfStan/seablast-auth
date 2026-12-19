<?php

declare(strict_types=1);

namespace Seablast\Auth;

/** @internal Email code operations on the identity manager's connection. */
trait EmailCodeRequests
{
    /** @return array<string, scalar|null>|null */
    private function fetchConfirmedCode(
        EmailLoginCode $codes,
        string $requestId,
        string $confirmationId,
        string $proof,
        bool $lock
    ): ?array {
        $row = $this->fetchEmailRequest($requestId, $lock, true);
        if (
            $row === null
            || !hash_equals($codes->proof($requestId, (string) $row['code_hash'], $confirmationId), $proof)
        ) {
            return null;
        }
        return $row;
    }

    /** @return array{userId: int, email: string, expiresAt: int}|null */
    public function getIdentityForEmailCode(
        EmailLoginCode $codes,
        string $requestId,
        string $confirmationId,
        string $proof
    ): ?array {
        $row = $this->fetchConfirmedCode($codes, $requestId, $confirmationId, $proof, false);
        return $row === null ? null : [
            'userId' => (int) $row['user_id'],
            'email' => (string) $row['email'],
            'expiresAt' => (int) $row['expires_at'],
        ];
    }

    /**
     * Owns its transaction. The caller sends both credentials only after commit.
     *
     * @return array{requestId: string, token: string, code: string, expiresAt: int}|null
     */
    public function issueEmailCode(EmailLoginCode $codes, string $email): ?array
    {
        $this->executeTransactionCommand('START TRANSACTION');
        try {
            $this->lockRateWindow('issue');
            $this->assertRegistrationAllowed($email);
            // Resolve aliases using the same database collation as the unique users.email index.
            $user = $this->fetchFirstRow(
                "SELECT email FROM `{$this->tablePrefix}users` WHERE email = ? LIMIT 1",
                's',
                [$email]
            );
            $account = $codes->accountHash((string) ($user['email'] ?? $email));
            if ($this->rateLimited($codes, 'issue', $account) || $this->isLoginEmailRecentlyRequested($email)) {
                $this->executeTransactionCommand('COMMIT');
                return null;
            }
            $token = $this->login($email);
            $requestId = bin2hex(random_bytes(16));
            $code = EmailLoginCode::generate();
            $updated = $this->executeWriteQuery(
                "UPDATE `{$this->tablePrefix}email_token` SET code_request_id = ?, code_hash = ? WHERE token = ?",
                'sss',
                [$requestId, $codes->codeHash($requestId, $code), $this->hashToken($token)]
            );
            $identity = $this->getIdentityForEmailToken($token);
            if ($updated !== 1 || $identity === null) {
                throw new \RuntimeException('Email code creation failed.');
            }
            $this->recordRateEvent($codes, 'issue', $account);
            $this->executeTransactionCommand('COMMIT');
            return [
                'requestId' => $requestId,
                'token' => $token,
                'code' => $code,
                'expiresAt' => $identity['expiresAt'],
            ];
        } catch (\Throwable $exception) {
            $this->executeTransactionCommand('ROLLBACK');
            throw $exception;
        }
    }

    /** Acquire the operation's exclusive lock before the transaction's first consistent read. */
    private function lockRateWindow(string $operation): void
    {
        $this->executeWriteQuery(
            "INSERT INTO `{$this->tablePrefix}email_login_rate_limit` (operation) VALUES (?)"
            . " ON DUPLICATE KEY UPDATE operation = ?",
            'ss',
            [$operation, $operation]
        );
        $this->executeWriteQuery(
            "DELETE FROM `{$this->tablePrefix}email_login_rate_event` WHERE operation = ?"
            . " AND created <= NOW() - INTERVAL 30 MINUTE ORDER BY created LIMIT 100",
            's',
            [$operation]
        );
    }

    /** Requires a proof from this browser's session-bound confirmation. */
    public function loginWithEmailCode(
        EmailLoginCode $codes,
        string $requestId,
        string $confirmationId,
        string $proof,
        int $expectedUserId
    ): bool {
        return $this->consumeEmailRequest(
            function () use ($codes, $requestId, $confirmationId, $proof) {
                return $this->fetchConfirmedCode($codes, $requestId, $confirmationId, $proof, true);
            },
            $expectedUserId
        );
    }

    private function rateLimited(EmailLoginCode $codes, string $operation, ?string $account): bool
    {
        $issue = $operation === 'issue';
        $row = $this->fetchFirstRow(
            "SELECT COUNT(CASE WHEN created > NOW() - INTERVAL 15 MINUTE THEN 1 END) AS app_count,"
            . " COUNT(CASE WHEN ip_hash = ? AND created > NOW() - INTERVAL 15 MINUTE THEN 1 END) AS ip_count,"
            . " COUNT(CASE WHEN account_hash = ? THEN 1 END) AS account_count,"
            . " COUNT(CASE WHEN account_hash = ? AND created > NOW() - INTERVAL 120 SECOND THEN 1 END) AS recent"
            . " FROM `{$this->tablePrefix}email_login_rate_event` WHERE operation = ?"
            . " AND created > NOW() - INTERVAL ? MINUTE",
            'ssssi',
            [$codes->ipHash(), $account, $account, $operation, $issue ? 15 : 30]
        );
        if ($row === null) {
            throw new \RuntimeException('Unavailable email rate limits.');
        }
        if ($issue) {
            return (int) $row['recent'] > 0
                || (int) $row['app_count'] >= $codes->limit(AuthConstant::EMAIL_CODE_REQUEST_APP_LIMIT, 200)
                || (int) $row['ip_count'] >= $codes->limit(AuthConstant::EMAIL_CODE_REQUEST_IP_LIMIT, 20)
                || (int) $row['account_count'] >= $codes->limit(AuthConstant::EMAIL_CODE_REQUEST_ACCOUNT_LIMIT, 3);
        }
        return (int) $row['app_count'] >= $codes->limit(AuthConstant::EMAIL_CODE_FAILURE_APP_LIMIT, 500)
            || (int) $row['ip_count'] >= $codes->limit(AuthConstant::EMAIL_CODE_FAILURE_IP_LIMIT, 50)
            || (int) $row['account_count'] >= $codes->limit(AuthConstant::EMAIL_CODE_FAILURE_ACCOUNT_LIMIT, 15);
    }

    private function recordRateEvent(EmailLoginCode $codes, string $operation, ?string $account): void
    {
        $this->executeWriteQuery(
            "INSERT INTO `{$this->tablePrefix}email_login_rate_event` (operation, ip_hash, account_hash)"
            . " VALUES (?, ?, ?)",
            'sss',
            [$operation, $codes->ipHash(), $account]
        );
    }

    /**
     * Accept only a request ID resolved from server-side session state. Unknown requests count against IP and app.
     *
     * @return array{userId: int, email: string, expiresAt: int, proof: string}|null
     */
    public function verifyEmailCode(
        EmailLoginCode $codes,
        ?string $requestId,
        ?string $code,
        string $confirmationId
    ): ?array {
        $this->executeTransactionCommand('START TRANSACTION');
        try {
            $this->lockRateWindow('failure');
            $row = $requestId === null ? null : $this->fetchEmailRequest($requestId, true, true);
            $account = $row === null ? null : $codes->accountHash((string) $row['email']);
            $result = null;
            if (!$this->rateLimited($codes, 'failure', $account)) {
                if (
                    $requestId !== null && $row !== null && $code !== null
                    && hash_equals((string) $row['code_hash'], $codes->codeHash($requestId, $code))
                ) {
                    $result = [
                        'userId' => (int) $row['user_id'],
                        'email' => (string) $row['email'],
                        'expiresAt' => (int) $row['expires_at'],
                        'proof' => $codes->proof($requestId, (string) $row['code_hash'], $confirmationId),
                    ];
                } else {
                    if ($row !== null) {
                        $this->executeWriteQuery(
                            "UPDATE `{$this->tablePrefix}email_token`"
                            . " SET code_hash = IF(code_failed_attempts >= 4, NULL, code_hash),"
                            . " code_failed_attempts = code_failed_attempts + 1 WHERE id = ?",
                            'i',
                            [(int) $row['id']]
                        );
                    }
                    $this->recordRateEvent($codes, 'failure', $account);
                }
            }
            $this->executeTransactionCommand('COMMIT');
            return $result;
        } catch (\Throwable $exception) {
            $this->executeTransactionCommand('ROLLBACK');
            throw $exception;
        }
    }
}
