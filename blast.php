<?php

/**
 * blast.php - CLI management script for deployment and development of a Seablast application.
 *
 * Seablast:v0.2.21
 *
 * Usage:
 *   php blast.php [--base-url http://localhost]   Set up the application and run Composer, Phinx and PHPUnit.
 *   php blast.php clean                           Preview and remove temporary files after confirmation.
 *   php blast.php main                            Switch to the main branch after confirmation.
 *   php blast.php phpstan                         Run PHPStan without --pro.
 *   php blast.php phpstan-pro                     Run PHPStan with --pro.
 *   php blast.php phpstan-remove                  Remove PHPStan packages.
 *   php blast.php self-update                     Copy the current Blast from the installed Seablast package.
 *   php blast.php --help | -h | -?                Show usage information.
 *
 * This file is standalone, supports PHP `>=7.2 <8.6`, and must not rely on vendor/autoload.php.
 */

declare(strict_types=1);

// Keep the standalone CLI and its functions together for Blast's single-file self-update.
// phpcs:disable PSR1.Files.SideEffects

// Defense in depth: the script must never execute through a web SAPI.
if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit;
}

/** @return array<string, mixed> */
function blastDefaults(): array
{
    return [
        'base_url' => 'http://localhost',
        // Directories protected against web access
        'directories' => ['cache', 'conf', 'log', 'src', 'views'],
        // Directory checks are derived from 'directories'; these are additional URLs to check.
        'protected_paths' => ['conf/', 'blast.php'],
        'cleanup_patterns' => ['cache/*.php', 'cache/*.lock'],
        'composer_command' => ['composer'],
        'use_phinx' => true,
        'vendor_dir' => 'vendor',
        'bin_dir' => 'vendor/bin',
        'phpstan_binary' => 'phpstan.phar',
        'phpstan_config' => 'conf/phpstan.webmozart-assert.neon',
        'phpstan_memory_limit' => '350M',
    ];
}

function blastMessage(string $message, bool $warning = false): void
{
    $stream = $warning ? STDERR : STDOUT;
    if ($warning && function_exists('stream_isatty') && stream_isatty($stream)) {
        $supportsColor = DIRECTORY_SEPARATOR !== '\\'
            || (function_exists('sapi_windows_vt100_support') && sapi_windows_vt100_support($stream, true));
        if ($supportsColor) {
            $message = "\033[31m" . $message . "\033[0m";
        }
    }
    fwrite($stream, $message . PHP_EOL);
}

function blastUsage(): void
{
    echo 'Usage: php blast.php [--base-url URL] [clean|main|phpstan|phpstan-pro|phpstan-remove|self-update]' . PHP_EOL;
}

/**
 * Load optional application and machine-specific overrides without initializing the framework.
 * Each file must return a callable accepting the configuration array by reference.
 *
 * @return array{
 *     base_url: string, directories: list<string>, protected_paths: list<string>, cleanup_patterns: list<string>,
 *     composer_command: non-empty-list<string>, vendor_dir: string, bin_dir: string, use_phinx: bool,
 *     phpstan_binary: string, phpstan_config: string, phpstan_memory_limit: string
 * }
 */
function blastLoadConfig(string $root): array
{
    $config = blastDefaults();

    foreach (['conf/blast.conf.php', 'conf/blast.conf.local.php'] as $relativePath) {
        $file = blastPath($root, $relativePath);
        if (!is_file($file)) {
            continue;
        }

        $override = require $file;
        if (!is_callable($override)) {
            throw new RuntimeException("Configuration must return a callable: $relativePath");
        }
        $override($config);
    }

    if (!is_bool($config['use_phinx'] ?? null)) {
        throw new RuntimeException("Configuration 'use_phinx' must be a boolean.");
    }

    $lists = [];
    foreach (['directories', 'protected_paths', 'cleanup_patterns', 'composer_command'] as $name) {
        if (!isset($config[$name]) || !is_array($config[$name])) {
            throw new RuntimeException("Configuration '$name' must be an array.");
        }
        $values = [];
        foreach ($config[$name] as $value) {
            if (!is_string($value) || $value === '') {
                throw new RuntimeException("Configuration '$name' must contain non-empty strings.");
            }
            $values[] = $value;
        }
        $lists[$name] = $values;
    }
    if ($lists['composer_command'] === []) {
        throw new RuntimeException("Configuration 'composer_command' must not be empty.");
    }
    $strings = [];
    $stringKeys = ['base_url', 'vendor_dir', 'bin_dir', 'phpstan_binary', 'phpstan_config', 'phpstan_memory_limit'];
    foreach ($stringKeys as $name) {
        if (!isset($config[$name]) || !is_string($config[$name]) || $config[$name] === '') {
            throw new RuntimeException("Configuration '$name' must be a non-empty string.");
        }
        $strings[$name] = $config[$name];
    }

    $config['base_url'] = $strings['base_url'];
    $config['directories'] = $lists['directories'];
    $config['protected_paths'] = $lists['protected_paths'];
    $config['cleanup_patterns'] = $lists['cleanup_patterns'];
    $config['composer_command'] = $lists['composer_command'];
    $config['vendor_dir'] = $strings['vendor_dir'];
    $config['bin_dir'] = $strings['bin_dir'];
    $config['phpstan_binary'] = $strings['phpstan_binary'];
    $config['phpstan_config'] = $strings['phpstan_config'];
    $config['phpstan_memory_limit'] = $strings['phpstan_memory_limit'];
    return $config;
}

/** Resolve only application-relative paths for local file operations. */
function blastPath(string $root, string $relativePath): string
{
    $normalized = str_replace('\\', '/', $relativePath);
    if (
        $normalized === ''
        || $normalized[0] === '/'
        || strpos($normalized, "\0") !== false
        || preg_match('~^[A-Za-z]:~', $normalized)
        || in_array('..', explode('/', $normalized), true)
    ) {
        throw new RuntimeException("Not a safe application-relative path: $relativePath");
    }
    return $root . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $normalized);
}

/** Resolve a configurable vendor or bin directory, which may live on another drive. */
function blastToolPath(string $root, string $path): string
{
    $normalized = str_replace('\\', '/', $path);
    if ($normalized === '' || strpos($normalized, "\0") !== false) {
        throw new RuntimeException('Invalid vendor/bin path.');
    }
    if ($normalized[0] === '/' || preg_match('~^[A-Za-z]:/~', $normalized)) {
        return str_replace('/', DIRECTORY_SEPARATOR, $normalized);
    }
    return blastPath($root, $path);
}

/**
 * @param list<string> $args
 * @return array{0: string, 1: string|null}
 */
function blastParseArgs(array $args): array
{
    $command = null;
    $baseUrl = null;
    for ($i = 0, $count = count($args); $i < $count; $i++) {
        if ($args[$i] === '--base-url') {
            $baseUrl = $args[++$i] ?? null;
            if ($baseUrl === null || $baseUrl === '' || strpos($baseUrl, '--') === 0) {
                throw new RuntimeException('Missing value for --base-url.');
            }
        } elseif ($args[$i] === '--help' || $args[$i] === '-h' || $args[$i] === '-?') {
            return ['help', $baseUrl];
        } elseif ($command === null && $args[$i] !== '' && $args[$i][0] !== '-') {
            $command = $args[$i];
        } else {
            throw new RuntimeException('Unexpected argument: ' . $args[$i]);
        }
    }
    return [$command ?? 'assemble', $baseUrl];
}

/** @param string[] $arguments */
function blastRun(array $arguments, string $root): void
{
    blastRunCommand($arguments, $root, false);
}

/**
 * Execute an external command with inherited stdin/stdout/stderr, forwarding stderr when checking for a retry.
 * Passing an argument array keeps quoting centralized, including on PHP 7.2, 7.3.
 * Do not pass untrusted shell fragments as command arguments.
 *
 * @param string[] $arguments
 */
function blastRunCommand(array $arguments, string $root, bool $retryDeleteFailure): void
{
    $arguments = array_values($arguments);
    if ($arguments === []) {
        throw new RuntimeException('Cannot execute an empty command.');
    }

    $windows = DIRECTORY_SEPARATOR === '\\';
    // Native commands can bypass shell quoting on PHP 7.4+; strings also support PHP 7.2, 7.3 and PHPStan 1.
    // Windows batch files and the usual Composer wrapper must still run through cmd.exe.
    // PHP 7.2, 7.3 accepts only the string form of proc_open().
    $escapedArguments = array_map('escapeshellarg', $arguments);
    if ($windows && preg_match('~^[A-Za-z0-9_.-]+$~D', $arguments[0])) {
        // Let cmd.exe resolve simple command names through PATH without quoting the executable.
        $escapedArguments[0] = $arguments[0];
    }
    $command = implode(' ', $escapedArguments);
    if ($windows && PHP_VERSION_ID < 80000 && $command[0] === '"') {
        // cmd.exe may strip the first quoted executable unless the whole line is quoted.
        $command = '"' . $command . '"';
    }
    $descriptors = [0 => STDIN, 1 => STDOUT, 2 => $retryDeleteFailure ? ['pipe', 'w'] : STDERR];
    $pipes = [];
    $process = proc_open($command, $descriptors, $pipes, $root);
    if (!is_resource($process)) {
        throw new RuntimeException('Could not start command: ' . $arguments[0]);
    }

    $deleteFailed = false;
    if ($retryDeleteFailure) {
        $marker = 'Could not delete ';
        $tail = '';
        while (!feof($pipes[2])) {
            $chunk = fread($pipes[2], 8192);
            if (in_array($chunk, [false, ''], true)) {
                break;
            }
            fwrite(STDERR, $chunk);
            // Composer can write the diagnostic across two chunks.
            $text = $tail . $chunk;
            $deleteFailed = $deleteFailed || strpos($text, $marker) !== false;
            $tail = substr($text, 1 - strlen($marker));
        }
        fclose($pipes[2]);
    }

    $exitCode = proc_close($process);
    if ($exitCode !== 0 && $deleteFailed) {
        blastMessage('Composer could not delete a file or directory. Retrying once in 2 seconds.', true);
        sleep(2);
        blastRun($arguments, $root);
        return;
    }
    if ($exitCode !== 0) {
        throw new RuntimeException('Command failed (exit ' . $exitCode . '): ' . implode(' ', $arguments));
    }
}

/**
 * @param array{composer_command: non-empty-list<string>} $config
 * @param string[] $args
 */
function blastComposer(array $config, string $root, array $args): void
{
    $retryDeleteFailure = //
      DIRECTORY_SEPARATOR === '\\' && in_array($args[0] ?? '', ['install', 'update', 'require'], true);
    blastRunCommand(array_merge($config['composer_command'], $args), $root, $retryDeleteFailure);
}

/**
 * Run a Composer-installed binary. On Windows, prefer its generated .bat proxy.
 * The PHP interpreter is used as a fallback for PHP/phar entrypoints.
 *
 * @param array{bin_dir: string} $config
 * @param string[] $args
 */
function blastVendorBinary(array $config, string $root, string $name, array $args = []): void
{
    $relative = rtrim(str_replace('\\', '/', $config['bin_dir']), '/') . '/' . $name;
    $binary = blastToolPath($root, $relative);
    $windows = DIRECTORY_SEPARATOR === '\\';

    if ($windows) {
        foreach (['.bat', '.cmd'] as $extension) {
            if (is_file($binary . $extension)) {
                blastRun(array_merge([$binary . $extension], $args), $root);
                return;
            }
        }
    }
    if (!is_file($binary)) {
        throw new RuntimeException("Vendor binary not found: $relative (run Composer first)");
    }

    if ($windows) {
        blastRun(array_merge([PHP_BINARY, $binary], $args), $root);
    } else {
        blastRun(array_merge([$binary], $args), $root);
    }
}

/**
 * Try a GET request and return the status without downloading the response body.
 * A missing curl extension is not fatal; PHP streams are the fallback.
 */
function blastHttpStatus(string $url): ?int
{
    if (function_exists('curl_init')) {
        $handle = curl_init($url);
        if ($handle === false) {
            return null;
        }
        curl_setopt($handle, CURLOPT_FOLLOWLOCATION, false);
        curl_setopt($handle, CURLOPT_CONNECTTIMEOUT, 3);
        curl_setopt($handle, CURLOPT_TIMEOUT, 5);
        curl_setopt($handle, CURLOPT_WRITEFUNCTION, static function ($handle, string $data): int {
            return strlen($data);
        });
        $result = curl_exec($handle);
        $status = (int) curl_getinfo($handle, CURLINFO_HTTP_CODE);
        curl_close($handle);
        return $result === false || $status === 0 ? null : $status;
    }

    if (!filter_var(ini_get('allow_url_fopen'), FILTER_VALIDATE_BOOLEAN)) {
        return null;
    }
    $context = stream_context_create(['http' => [
        'method' => 'GET', 'ignore_errors' => true, 'follow_location' => 0, 'timeout' => 5,
    ]]);
    // Blast reports an unreachable URL after this probe returns null.
    set_error_handler(static function (): bool {
        return true;
    }, E_WARNING);
    try {
        $stream = fopen($url, 'rb', false, $context);
    } finally {
        restore_error_handler();
    }
    if ($stream === false) {
        return null;
    }
    $meta = stream_get_meta_data($stream);
    fclose($stream);
    $headers = $meta['wrapper_data'] ?? [];
    if (!is_array($headers)) {
        return null;
    }
    foreach ($headers as $header) {
        if (is_string($header) && preg_match('~^HTTP/\S+\s+(\d{3})\b~i', $header, $matches)) {
            return (int) $matches[1];
        }
    }
    return null;
}

/** Build a URL for the configured web-root-relative path. */
function blastWebUrl(string $baseUrl, string $path): string
{
    $path = str_replace('\\', '/', $path);
    $trailingSlash = substr($path, -1) === '/';
    $segments = explode('/', trim($path, '/'));
    $encoded = implode('/', array_map('rawurlencode', $segments));
    return rtrim($baseUrl, '/') . '/' . $encoded . ($trailingSlash ? '/' : '');
}

/** @param array{base_url: string, directories: list<string>, protected_paths: list<string>, use_phinx: bool} $config */
function blastSetupEnvironment(array $config, string $root): bool
{
    blastMessage('-- Setting up environment --');
    foreach ($config['directories'] as $directory) {
        $absolute = blastPath($root, $directory);
        if (!is_dir($absolute)) {
            if (!mkdir($absolute, 0775, true) && !is_dir($absolute)) {
                throw new RuntimeException("Cannot create directory: $directory");
            }
            blastMessage("Created missing directory: $directory");
        }
    }

    // Verify that private directories and management scripts cannot be served over HTTP.
    $paths = array_merge(
        array_map(static function (string $directory): string {
            return rtrim(str_replace('\\', '/', $directory), '/') . '/';
        }, $config['directories']),
        $config['protected_paths']
    );
    foreach (array_unique($paths) as $path) {
        blastPath($root, $path); // Reject unsafe relative paths in configuration.
        $url = blastWebUrl($config['base_url'], $path);
        $status = blastHttpStatus($url);
        if ($status === 403 || $status === 404) {
            blastMessage("[OK] $url is not accessible ($status).");
        } elseif ($status === null) {
            blastMessage(
                "Warning: $url could not be checked (server unreachable or HTTP transport unavailable).",
                true
            );
        } else {
            blastMessage("Warning: $url may be accessible (HTTP $status).", true);
        }
    }

    // Create the local application configuration, then stop so it can be edited.
    $appConfig = blastPath($root, 'conf/app.conf.local.php');
    $appTemplate = blastPath($root, 'conf/app.conf.dist.php');
    if (!is_file($appConfig) && is_file($appTemplate)) {
        if (!copy($appTemplate, $appConfig)) {
            throw new RuntimeException('Could not create conf/app.conf.local.php');
        }
        blastMessage('Check/modify the newly created conf/app.conf.local.php', true);
        return false;
    }

    if (!$config['use_phinx']) {
        return true;
    }

    // A Phinx configuration is required to run the test and development migrations.
    $phinxConfig = blastPath($root, 'conf/phinx.local.php');
    $phinxTemplate = blastPath($root, 'conf/phinx.dist.php');
    if (!is_file($phinxConfig)) {
        if (!is_file($phinxTemplate)) {
            throw new RuntimeException('conf/phinx.dist.php template is required for a Seablast application.');
        }
        if (!copy($phinxTemplate, $phinxConfig)) {
            throw new RuntimeException('Could not create conf/phinx.local.php');
        }
        blastMessage('Check/modify the newly created conf/phinx.local.php', true);
        return false;
    }
    return true;
}

/** @param array{bin_dir: string} $config */
function blastPhpUnit(array $config, string $root): void
{
    if (!is_file(blastPath($root, 'phpunit.xml'))) {
        blastMessage('NO phpunit.xml CONFIGURATION, no PHPUnit testing', true);
        return;
    }
    blastMessage('-- Running PHPUnit --');
    blastVendorBinary($config, $root, 'phpunit');
}

/** @param array{composer_command: non-empty-list<string>, bin_dir: string, use_phinx: bool} $config */
function blastAssemble(array $config, string $root): void
{
    blastMessage('-- Updating Composer dependencies --');
    blastComposer($config, $root, ['update', '-a', '--prefer-dist', '--no-progress']);

    if ($config['use_phinx']) {
        blastMessage('-- Running database migrations: testing --');
        // Prepare a separate test database. Its credentials belong in the testing
        // section of conf/phinx.local.php; drop its tables when migrations change.
        blastVendorBinary($config, $root, 'phinx', [
            'migrate', '-e', 'testing', '--configuration', './conf/phinx.local.php',
        ]);
    } else {
        blastMessage('-- Phinx migrations are skipped --', true);
    }

    // PHPUnit must explicitly use the testing database; Phinx's -e does not configure PHPUnit.
    // A failing test must prevent the development migrations from running.
    blastPhpUnit($config, $root);

    if ($config['use_phinx']) {
        blastMessage('-- Running database migrations: development --');
        blastVendorBinary($config, $root, 'phinx', [
            'migrate', '-e', 'development', '--configuration', './conf/phinx.local.php',
        ]);
    }
}

/** @param array{cleanup_patterns: list<string>} $config */
function blastClean(array $config, string $root): void
{
    $matches = [];
    foreach ($config['cleanup_patterns'] as $pattern) {
        $files = glob(blastPath($root, $pattern));
        foreach ($files === false ? [] : $files as $file) {
            if (is_file($file) || is_link($file)) {
                $matches[$file] = $file;
            }
        }
    }
    sort($matches, SORT_STRING);
    blastMessage('-- Files to be deleted (preview) --');
    foreach ($matches as $file) {
        blastMessage(substr($file, strlen($root) + 1));
    }
    if ($matches === []) {
        blastMessage('Nothing to delete.');
        return;
    }

    echo 'Do you really want to delete the files listed above? Type YES to continue: ';
    if (trim((string) fgets(STDIN)) !== 'YES') {
        blastMessage('Aborted.');
        return;
    }
    blastMessage('-- Deleting temporary files --');
    foreach ($matches as $file) {
        if (!unlink($file)) {
            throw new RuntimeException("Could not delete $file");
        }
        blastMessage('Deleted: ' . substr($file, strlen($root) + 1));
    }
    blastMessage('Done.');
}

function blastMain(string $root): void
{
    // Preserve the explicit confirmation before changing the Git working tree.
    blastMessage('Switches the working tree to main and pulls from origin (merging, not rebasing).');
    echo 'Continue? [y/N] ';
    if (strtolower(trim((string) fgets(STDIN))) !== 'y') {
        blastMessage('Aborted.');
        return;
    }
    blastMessage('-- Switching to main branch --');
    blastRun(['git', 'checkout', '--end-of-options', 'main', '--'], $root);
    blastRun(['git', 'pull', '--progress', '-v', '--no-rebase', '--tags', '--prune', '--', 'origin'], $root);
}

/**
 * @param array{
 *     composer_command: non-empty-list<string>, bin_dir: string,
 *     phpstan_binary: string, phpstan_config: string, phpstan_memory_limit: string
 * } $config
 */
function blastPhpStan(array $config, string $root, bool $pro): void
{
    blastMessage('-- Installing Composer dependencies --');
    blastComposer($config, $root, ['install', '-a', '--prefer-dist', '--no-progress']);

    blastMessage('-- Installing PHPStan with Webmozart Assert integration --');
    blastComposer($config, $root, [
        'require', '--dev', 'phpstan/phpstan-webmozart-assert',
        '--prefer-dist', '--no-progress', '--with-all-dependencies',
    ]);
    if (is_file(blastPath($root, 'phpunit.xml'))) {
        blastMessage('-- Installing PHPStan PHPUnit integration --');
        blastComposer($config, $root, [
            'require', '--dev', 'phpstan/phpstan-phpunit',
            '--prefer-dist', '--no-progress', '--with-all-dependencies',
        ]);
    } else {
        blastMessage('NO phpunit.xml CONFIGURATION, no PHPStan PHPUnit plugin required', true);
    }
    blastPhpUnit($config, $root);

    blastMessage('-- Running PHPStan Analysis --');
    blastVendorBinary($config, $root, $config['phpstan_binary'], ['--version']);
    $args = [
        '--configuration=' . $config['phpstan_config'],
        'analyse', '.', '--memory-limit', $config['phpstan_memory_limit'],
    ];
    if ($pro) {
        $args[] = '--pro';
    }
    blastVendorBinary($config, $root, $config['phpstan_binary'], $args);
}

/** @param array{composer_command: non-empty-list<string>} $config */
function blastPhpStanRemove(array $config, string $root): void
{
    blastMessage('-- Removing PHPStan packages --');
    // The PHPUnit integration may not have been installed previously.
    blastComposer($config, $root, ['remove', '--dev', 'phpstan/phpstan-phpunit']);
    blastComposer($config, $root, ['remove', '--dev', 'phpstan/phpstan-webmozart-assert']);
}

/** @param array{vendor_dir: string} $config */
function blastSelfUpdate(array $config, string $root): void
{
    $source = blastToolPath($root, rtrim($config['vendor_dir'], '/\\') . '/seablast/seablast/blast.php');
    $target = __FILE__;
    if (!is_file($source)) {
        throw new RuntimeException("Self-update source not found: $source (run Composer first)");
    }
    if (realpath($source) === realpath($target) || hash_file('sha256', $source) === hash_file('sha256', $target)) {
        blastMessage('Self-update: Blast is already up to date.');
        return;
    }

    // Do not replace the running code before validating the newer PHP file.
    blastRun([PHP_BINARY, '-l', $source], $root);

    // Keep the staged PHP source under the protected conf/ directory when possible.
    $stageDir = is_dir(blastPath($root, 'conf')) ? blastPath($root, 'conf') : sys_get_temp_dir();
    $staged = tempnam($stageDir, '.blast-update-');
    $backup = tempnam(sys_get_temp_dir(), 'blast-backup-');
    if ($staged === false || $backup === false) {
        throw new RuntimeException('Could not create temporary files for self-update.');
    }
    $stagedPhp = $staged . '.php';
    try {
        if (!rename($staged, $stagedPhp) || !copy($source, $stagedPhp) || !copy($target, $backup)) {
            throw new RuntimeException('Could not stage the Blast update.');
        }
        // Rename is atomic on the same filesystem where supported; copy is a Windows fallback.
        if (!rename($stagedPhp, $target) && !copy($stagedPhp, $target)) {
            throw new RuntimeException('Could not replace blast.php.');
        }
        if (hash_file('sha256', $target) !== hash_file('sha256', $source)) {
            copy($backup, $target);
            throw new RuntimeException('Updated file failed integrity verification; attempted restore.');
        }
        blastMessage('Self-update successful. Review the changes before committing; the new code runs next time.');
    } finally {
        foreach ([$staged, $stagedPhp, $backup] as $temporaryFile) {
            if (is_file($temporaryFile)) {
                unlink($temporaryFile);
            }
        }
    }
}

try {
    $root = __DIR__;
    if (!is_file(blastPath($root, 'composer.json'))) {
        throw new RuntimeException('A composer.json file is required next to blast.php.');
    }
    if (!isset($argv)) {
        throw new RuntimeException('CLI arguments are unavailable; enable register_argc_argv.');
    }
    [$command, $baseUrl] = blastParseArgs(array_slice($argv, 1));
    if ($command === 'help') {
        blastUsage();
        exit(0);
    }
    $config = blastLoadConfig($root);
    if ($baseUrl !== null) {
        $config['base_url'] = $baseUrl;
    }
    $parsedUrl = parse_url($config['base_url']);
    if (
        $parsedUrl === false || !isset($parsedUrl['scheme'], $parsedUrl['host'])
        || !in_array(strtolower($parsedUrl['scheme']), ['http', 'https'], true)
    ) {
        throw new RuntimeException('base_url must be an http:// or https:// URL with a hostname.');
    }

    switch ($command) {
        case 'assemble':
            if (blastSetupEnvironment($config, $root)) {
                blastAssemble($config, $root);
            }
            break;
        case 'clean':
            blastClean($config, $root);
            break;
        case 'main':
            blastMain($root);
            break;
        case 'phpstan':
        case 'phpstan-pro':
            blastPhpStan($config, $root, $command === 'phpstan-pro');
            break;
        case 'phpstan-remove':
            blastPhpStanRemove($config, $root);
            break;
        case 'self-update':
            blastSelfUpdate($config, $root);
            break;
        default:
            throw new RuntimeException("Unknown option: $command");
    }
} catch (Throwable $exception) {
    blastMessage('ERROR: ' . $exception->getMessage(), true);
    exit(1);
}
