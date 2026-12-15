<?php

declare(strict_types=1);

namespace Pam\Credentials;

/** ASAuthorizationAppleIDProvider.CredentialState (wire values of pam-native.idl.json). */
enum AppleCredentialState: int
{
    /** The user still authorizes the app. */
    case Authorized = 1;
    /** The user revoked the app in Settings, or signed out of their Apple Account: sign them out. */
    case Revoked = 2;
    /** Apple knows no such user for this app: sign them out. */
    case NotFound = 3;
    /** The app moved to another team: migrate the user with Apple's transfer identifier. */
    case Transferred = 4;
}
