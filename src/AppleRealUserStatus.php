<?php

declare(strict_types=1);

namespace Pam\Credentials;

/** ASUserDetectionStatus, Apple's guess on whether a person is signing in (wire values of pam-native.idl.json). */
enum AppleRealUserStatus: int
{
    /** Not reported (later sign-ins, or the device does not tell). */
    case Unsupported = 1;
    /** Apple cannot tell: do not block the user, but you may verify further. */
    case Unknown = 2;
    /** Very likely a real person. */
    case LikelyReal = 3;
}
