<?php

declare(strict_types=1);

namespace Pam\Credentials;

use Pam\Native\Plugin\PluginProvider;

/** Nothing to register: the plugin is the `credentials` native module and the RestoreCredential facade. */
final class CredentialsPluginProvider implements PluginProvider
{
    public function register(): void
    {
    }

    public function boot(): void
    {
    }
}
