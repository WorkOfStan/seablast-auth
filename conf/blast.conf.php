<?php

/**
 * Application-specific Blast configuration.
 * Store as conf/blast.conf.php (a machine-specific override can be
 * placed in conf/blast.conf.local.php and excluded from version control).
 */

declare(strict_types=1);

return static function (array &$config): void {
    // Override the URL that Blast uses for the web inaccessibility checks. Should be in conf/blast.conf.local.php
    //$config['base_url'] = 'http://localhost/my-application';

    // Add directories that must exist and must not be accessible over HTTP.
    //$directories = $config['directories'] ?? [];
    //if (!is_array($directories)) {
    //    throw new RuntimeException("Configuration 'directories' must be an array.");
    //}
    //$directories[] = 'private-data';
    //$directories[] = 'uploads/private';
    //$config['directories'] = $directories;
    $config['directories'] = ['conf', 'log', 'src', 'tests', 'views'];

    // Check additional private files; existing directories are checked automatically.
    $protectedPaths = $config['protected_paths'] ?? [];
    if (!is_array($protectedPaths)) {
        throw new RuntimeException("Configuration 'protected_paths' must be an array.");
    }
    //$protectedPaths[] = 'private-data/smoke-test.txt';
    //$protectedPaths[] = 'conf/app.conf.local.php';
    //$config['protected_paths'] = $protectedPaths;

    // Optional: use Composer binaries installed in a non-default location.
    //$config['vendor_dir'] = 'vendor';
    //$config['bin_dir'] = 'vendor/bin';

    // Optional: customize Composer invocation, e.g. to use a local composer.phar.
    //$config['composer_command'] = [PHP_BINARY, 'composer.phar'];

    // For applications without Phinx migrations, skip Phinx setup and both migration runs.
    //$config['use_phinx'] = false;
};
