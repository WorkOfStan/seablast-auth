<?php

declare(strict_types=1);

use Phinx\Db\Adapter\MysqlAdapter;
use Phinx\Migration\AbstractMigration;

final class AddEmailLoginCodes extends AbstractMigration
{
    public function change(): void
    {
        $ascii = ['null' => false, 'encoding' => 'ascii', 'collation' => 'ascii_bin'];
        $this->table('email_token')
            ->addColumn('code_request_id', 'char', ['limit' => 32, 'null' => true] + $ascii)
            ->addColumn('code_hash', 'char', ['limit' => 64, 'null' => true] + $ascii)
            ->addColumn('code_failed_attempts', 'integer', [
                'limit' => MysqlAdapter::INT_TINY, 'null' => false, 'signed' => false, 'default' => 0,
            ])
            ->addIndex(['code_request_id'], ['unique' => true])
            ->update();

        // One lock per operation serializes its global, IP and account checks in the same transaction.
        $this->table('email_login_rate_limit', ['engine' => 'InnoDB', 'id' => false, 'primary_key' => ['operation']])
            ->addColumn('operation', 'string', ['limit' => 12] + $ascii)
            ->create();
        $this->table('email_login_rate_event', ['engine' => 'InnoDB'])
            ->addColumn('operation', 'string', ['limit' => 12] + $ascii)
            ->addColumn('ip_hash', 'char', ['limit' => 64] + $ascii)
            ->addColumn('account_hash', 'char', ['limit' => 64, 'null' => true] + $ascii)
            ->addColumn('created', 'timestamp', ['null' => false, 'default' => 'CURRENT_TIMESTAMP'])
            ->addIndex(['operation', 'created'])
            ->addIndex(['operation', 'account_hash', 'created'])
            ->addIndex(['operation', 'ip_hash', 'created'])
            ->create();
    }
}
