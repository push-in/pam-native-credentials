<?php

declare(strict_types=1);

namespace Pam\Credentials;

/** How the native module answered one call (wire values of pam-native.idl.json). */
enum RestoreCredentialStatus: int
{
    case Done = 1;
    case Unsupported = 2;
    case Failed = 3;
}
