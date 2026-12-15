<?php

declare(strict_types=1);

namespace Pam\Credentials;

/** Apple's sheet failed or the user closed it (`cancelled`). */
final class AppleSignInError extends AppleSignInException
{
}
