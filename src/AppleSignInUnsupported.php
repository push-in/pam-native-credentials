<?php

declare(strict_types=1);

namespace Pam\Credentials;

/**
 * No Sign in with Apple here, and asking again will not change that:
 * Android (use Apple's web flow through pam-native-auth-session), a host
 * built without this plugin, or an app without `plugins.credentials.appleSignIn`.
 */
final class AppleSignInUnsupported extends AppleSignInException
{
}
