<?php

declare(strict_types=1);

namespace Pam\Credentials;

use InvalidArgumentException;
use RuntimeException;

/**
 * Why Sign in with Apple did not sign in or check a user. The reason is one
 * of the `Credentials::ERROR_*` names; the message never carries Apple's own
 * text.
 */
abstract class AppleSignInException extends RuntimeException
{
    final public function __construct(public readonly string $reason)
    {
        if (preg_match('/^[a-z][A-Za-z0-9]{0,63}$/D', $reason) !== 1) {
            throw new InvalidArgumentException('A Sign in with Apple error reason is a short identifier.');
        }
        parent::__construct("Sign in with Apple failed: {$reason}");
    }
}
