<?php

declare(strict_types=1);

namespace Seablast\Auth;

use Seablast\Auth\Exceptions\DbmsException;

/** @internal Shared MySQLi operations for the authentication managers. */
trait PreparedQueries
{
    /**
     * Bind raw values and execute. The caller owns the returned statement.
     *
     * @param array<int, int|string|null> $values
     * @return \mysqli_stmt|false
     * @phpstan-return ($returnFalse is true ? \mysqli_stmt|false : \mysqli_stmt)
     */
    private function executeStatement(string $query, string $types, array $values, bool $returnFalse = false)
    {
        $stmt = $this->mysqli->prepare($query);
        if ($stmt === false) {
            if (!$returnFalse) {
                // Preparation errors describe the SQL template, before any values have been bound.
                throw new DbmsException($this->mysqli->errno . ': ' . $this->mysqli->error);
            }
            return false;
        }
        try {
            if ($stmt->bind_param($types, ...$values) && $stmt->execute()) {
                return $stmt;
            }
        } catch (\mysqli_sql_exception $exception) {
            $stmt->close();
            // Execution errors can include the bound values.
            throw new \mysqli_sql_exception('Database statement failed.', (int) $exception->getCode());
        } catch (\Throwable $exception) {
            $stmt->close();
            throw $exception;
        }
        $stmt->close();
        if (!$returnFalse) {
            throw new DbmsException('Database statement failed.');
        }
        return false;
    }

    /**
     * Fetch associative rows through bound columns, including on installations without mysqlnd.
     *
     * @param array<int, int|string|null> $values
     * @return array<int, array<string, scalar|null>>
     */
    private function fetchRows(string $query, string $types, array $values): array
    {
        $stmt = $this->executeStatement($query, $types, $values);
        try {
            $metadata = $stmt->result_metadata();
            if ($metadata === false) {
                throw new DbmsException('Could not read result columns.');
            }
            $columns = array_column($metadata->fetch_fields(), 'name');
            $metadata->free();
            $buffer = array_fill(0, count($columns), null);
            if (!$stmt->bind_result(...$buffer) || !is_array($buffer)) {
                throw new DbmsException('Could not bind result columns.');
            }
            $rows = [];
            while (($status = $stmt->fetch()) === true) {
                $row = [];
                foreach ($columns as $index => $column) {
                    $value = $buffer[$index];
                    if ($value !== null && !is_scalar($value)) {
                        throw new DbmsException('Unexpected database column type.');
                    }
                    $row[$column] = $value;
                }
                $rows[] = $row;
            }
            if ($status === false) {
                throw new DbmsException('Could not fetch result row.');
            }
            return $rows;
        } finally {
            $stmt->close();
        }
    }
}
