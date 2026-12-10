<?php

declare(strict_types=1);

namespace Pam\Credentials;

use InvalidArgumentException;
use RuntimeException;

/**
 * Why a restore credential call did not save, read or clear the credential.
 * The reason is one of the `RestoreCredential::ERROR_*` names. The message
 * never carries the platform's own text, so logging the exception does not
 * leak what Google Play services said about the device or the account.
 */
abstract class RestoreCredentialException extends RuntimeException
{
    final public function __construct(public readonly string $reason)
    {
        if (preg_match('/^[a-z][A-Za-z0-9]{0,63}$/D', $reason) !== 1) {
            throw new InvalidArgumentException('A restore credential error reason is a short identifier.');
        }
        parent::__construct("Restore credential call failed: {$reason}");
    }
}
