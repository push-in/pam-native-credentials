<?php

declare(strict_types=1);

namespace Pam\Credentials;

/**
 * This device or build has no Restore Credentials, and asking again will not
 * change that: iOS (the Keychain with iCloud already restores there), a
 * native host built without this plugin, Android 8 (the API needs Android
 * 9), an Android device without Google Play services, or one whose Play
 * services are older than the API needs (24.22). Sign the user in the usual
 * way.
 */
final class RestoreCredentialUnsupported extends RestoreCredentialException
{
}
