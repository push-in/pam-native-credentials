<?php

declare(strict_types=1);

namespace Pam\Credentials;

/**
 * The Credential Manager failed this call. isRetryable() tells the failures
 * Android documents as transient: retry those later.
 */
final class RestoreCredentialError extends RestoreCredentialException
{
    private const array RETRYABLE = [RestoreCredential::ERROR_INTERRUPTED];

    public function isRetryable(): bool
    {
        return in_array($this->reason, self::RETRYABLE, true);
    }
}
