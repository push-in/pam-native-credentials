<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.svg">
  <img src=".github/assets/banner-light.svg" width="880" alt="pam-native-credentials: Restore Credentials in PHP for PAM Native, sign-in restored without a tap on a new Android device.">
</picture>

**The user moves to a new Android phone and opens your app already signed in.**<br>
Android's Restore Credentials from PHP: a WebAuthn key that Google Play services carries to the new device, checked by your server. On iOS, [Sign in with Apple](#apple).

[![Packagist](https://img.shields.io/packagist/v/pushinbr/pam-native-credentials?label=packagist&color=f53003)](https://packagist.org/packages/pushinbr/pam-native-credentials)
[![Latest release](https://img.shields.io/github/v/release/push-in/pam-native-credentials?label=release&color=e3a008)](https://github.com/push-in/pam-native-credentials/releases/latest)
![PHP 8.5](https://img.shields.io/badge/php-8.5-777bb4)
[![CI](https://img.shields.io/github/actions/workflow/status/push-in/pam-native-credentials/ci.yml?branch=main&label=ci)](https://github.com/push-in/pam-native-credentials/actions/workflows/ci.yml)
[![License](https://img.shields.io/github/license/push-in/pam-native-credentials?color=1f6feb)](LICENSE)

[Install](#install) · [Quick example](#quick-example) · [API](#api) · [Errors](#errors) · [Server](#server) · [Sign in with Apple](#apple) · [Limits](#limits) · [Testing](#testing) · [Evaluated packages](#evaluated-packages)

</div>

<a id="install"></a>
## <picture><img src=".github/assets/icons/terminal.svg" width="22" height="22" alt=""></picture> Install

Inside a PAM Native project (core 1.59.2 or later):

```sh
pam composer require pushinbr/pam-native-credentials
```

Rebuild the app afterwards: the plugin adds `androidx.credentials` to the Android build. New to PAM? `pam init my-app --template native` creates a project (see the [PAM Native overview](https://pamphp.com/native/overview/)).

**Why now:** from April 2027, Google Play requires apps with a sign-in (optional or mandatory) to support [zero-tap sign-in restoration](https://support.google.com/googleplay/android-developer/answer/17492799) when a user moves from an old Android device to a new one. Restore Credentials is the API Google points to.

Nothing to configure in the Play Console, and no `assetlinks.json`: Play services binds the key to your package name and signing certificate. You need a WebAuthn server (see [Server](#server)).

<a id="quick-example"></a>
## <picture><img src=".github/assets/icons/code.svg" width="22" height="22" alt=""></picture> Quick example

Three moments in the app's life. The options come from your server and the responses go back to it; the app only carries them.

```php
use Pam\Credentials\RestoreCredential;
use Pam\Credentials\RestoreCredentialError;
use Pam\Credentials\RestoreCredentialException;
use Pam\Credentials\RestoreCredentialUnsupported;

// 1. After every sign-in (and once on start for users already signed in):
//    a restore key for this account, verified and kept by the server.
function saveRestoreKey(string $registrationOptionsJson, bool $cloudBackup = true): void
{
    RestoreCredential::save($registrationOptionsJson, $cloudBackup)
        ->then(fn (string $registration) => $api->post('/restore-key', $registration))
        ->catch(function (RestoreCredentialException $error) use ($registrationOptionsJson, $cloudBackup): void {
            // No screen lock or no Android backup: keep a key for device-to-device transfers.
            if ($cloudBackup && $error->reason === RestoreCredential::ERROR_E2EE_UNAVAILABLE) {
                saveRestoreKey($registrationOptionsJson, cloudBackup: false);
            }
            // RestoreCredentialUnsupported: iOS, Android 8, no or old Play services. Nothing to do.
        });
}

// 2. On the first start, when there is no session: was the user signed in on their old phone?
RestoreCredential::get($authenticationOptionsJson)
    ->then(function (?string $assertion): void {
        if ($assertion === null) {
            showSignIn(); // No restore key on this device.
            return;
        }
        $api->post('/restore-key/sign-in', $assertion); // The server answers with a session.
    })
    ->catch(fn (RestoreCredentialException $error) => showSignIn());

// 3. On sign-out: delete the key here and in the backup (and deactivate it on the server).
RestoreCredential::clear();
```

Keep a "restore key saved" flag out of the backup (for example in a file the app excludes from Auto Backup), so the new device makes its own key after the restored sign-in instead of trusting a copied flag.

<a id="api"></a>
## <picture><img src=".github/assets/icons/plug.svg" width="22" height="22" alt=""></picture> API

All methods are static on `Pam\Credentials\RestoreCredential` and return a `Thenable`.

| Method | Fulfills with | Notes |
| --- | --- | --- |
| `save(string $requestJson, bool $cloudBackup = true)` | the registration response JSON (`RegistrationResponseJSON`) | Creates the app's restore key, replacing the previous one (one per app on a device). `$cloudBackup` also keeps it in the user's end-to-end encrypted backup; without it, only a device-to-device transfer during setup carries it |
| `get(string $requestJson)` | the authentication response JSON (`AuthenticationResponseJSON`), or `null` | `null` when the device has no restore key. Reading does not consume the key |
| `clear()` | `null` | Deletes the restore key on the device; the backup copy goes at the next backup sync. Clearing when there is none succeeds |

**Options the plugin refuses before calling Android** (`InvalidArgumentException`), so a bug on the server shows up in PHP and not as a Play services error:

- not a JSON object, or longer than `RestoreCredential::MAX_REQUEST_JSON_LENGTH` (64 KiB);
- `save()`: no `challenge`, `rp.id`, `user.id` or non-empty `pubKeyCredParams` list; `challenge` or `user.id` not unpadded base64url; `user.id` longer than 64 bytes. Include ES256 (`{"type": "public-key", "alg": -7}`): Play services makes P-256 keys;
- `get()`: no `challenge` (unpadded base64url) or `rpId`.

The JSON strings go through byte for byte, both ways.

<a id="errors"></a>
## <picture><img src=".github/assets/icons/shield.svg" width="22" height="22" alt=""></picture> Errors

Rejections are `RestoreCredentialException`s with a `reason`. The message is always `Restore credential call failed: <reason>`: the platform's own text is never passed on, so logging the exception does not leak what Play services said about the device or the account.

| `reason` (class) | When |
| --- | --- |
| `unsupported` (`RestoreCredentialUnsupported`) | iOS; Android 8 (the API needs Android 9); no Google Play services, or older than 24.22; a build without the plugin. Asking again will not help |
| `e2eeUnavailable` (`RestoreCredentialError`) | `save()` with `$cloudBackup` on a device without a screen lock (PIN, pattern or password) or without Android backup. Save again with `cloudBackup: false` |
| `invalidRequest` (`RestoreCredentialError`) | Play services refused the options (for example a `user.id` that is not base64url) |
| `interrupted` (`RestoreCredentialError`, `isRetryable()`) | The call was interrupted; retry later |
| `cancelled` (`RestoreCredentialError`) | The call was cancelled |
| `invalidResponse` (`RestoreCredentialError`) | The native module answered outside its contract |
| `unexpectedError` (`RestoreCredentialError`) | Any other Credential Manager failure |

<a id="server"></a>
## <picture><img src=".github/assets/icons/shield.svg" width="22" height="22" alt=""></picture> Server

A restore key is a WebAuthn credential, so the server is a WebAuthn relying party: it makes the options, verifies the registration and keeps the public key, and on a new device verifies the assertion and opens a session. With Nimbus, [`pushinbr/nimbus-2fa`](https://github.com/push-in/pam/tree/main/packages/nimbus-2fa) 0.8.5 or newer (on [`web-auth/webauthn-lib`](https://packagist.org/packages/web-auth/webauthn-lib) 5.3) does all of it with `Passkeys::forRestoreKeys()`, which keeps restore keys apart from the user's passkeys (run its `add_webauthn_credential_kind` migration). `webauthn-lib` is only a suggestion of `nimbus-2fa`, so require both:

```sh
pam composer require pushinbr/nimbus-2fa:^0.8.5 web-auth/webauthn-lib:^5.3.18
```

```php
use Nimbus\TwoFactor\Passkeys;

// The app's origin, as Android reports it in clientDataJSON: the SHA-256 of
// the signing certificate (keytool -list -v, or the Play Console's app signing
// page), base64url without padding. Debug and release builds differ.
$sha256 = 'AB:CD:...'; // the certificate's SHA-256 fingerprint
$appOrigin = 'android:apk-key-hash:'.rtrim(strtr(base64_encode(hex2bin(str_replace(':', '', $sha256))), '+/', '-_'), '=');

// Restore keys only: the app's origins (never a web origin), no user verification.
$restoreKeys = Passkeys::forRestoreKeys($store, 'Example', 'example.com', [$appOrigin]);

// Signed-in user: options for save(). Keep the token with the session.
['token' => $token, 'options' => $options] = $restoreKeys->registrationOptions($userId, $userEmail);
// ...the app sends back the registration response JSON:
$restoreKeys->register($userId, $token, $registrationJson, name: 'Android restore key');

// New device, nobody signed in yet: options for get(), not tied to a user.
['token' => $token, 'options' => $options] = $restoreKeys->authenticationOptions();
// ...the app sends back the authentication response JSON:
$userId = $restoreKeys->authenticate($token, $assertionJson); // null when it does not verify
```

Send `json_encode($options)` to the app. What Google asks of the server, and how it maps here:

- **No user verification on restore.** The restore assertion has `uv = false` (Android signs it without a prompt). `forRestoreKeys()` asks for `discouraged`, which accepts that.
- **Keep restore keys apart from passkeys.** A restore key, signed without user verification and kept in the cloud backup, must never count as a passkey or a second factor, and a passkey must not sign in on the restore endpoint. `forRestoreKeys()` stores them as their own kind: they do not authenticate on the sign-in `Passkeys`, `TwoFactorLogin` refuses them, and they stay out of the passkey list and routes. Do not use a plain `new Passkeys(...)` for restore keys.
- **One user, several devices:** each device has its own key, and a restored key keeps its credential ID. Keep a key valid for a while after the old phone signs out, so the new phone can still use it.
- **Revoke on the server.** `clear()` cannot reach a lost or wiped phone: on sign-out everywhere, a password reset or a revoked session, delete the user's restore keys (`$restoreKeys->deleteAll($userId)`), so an old backup cannot sign in later.

Google's [server-side guidelines](https://developer.android.com/identity/sign-in/restore-credentials-implementation#server-side-guidelines) describe these in full.

<a id="apple"></a>
## <picture><img src=".github/assets/icons/shield.svg" width="22" height="22" alt=""></picture> Sign in with Apple (iOS)

The App Store asks for Sign in with Apple when an app offers another social sign-in, such as Google through [`pam-native-auth-session`](https://github.com/push-in/pam-native-auth-session) ([App Review Guideline 4.8](https://developer.apple.com/app-store/review/guidelines/#login-services)). The plugin shows Apple's own sheet (`AuthenticationServices`); your server checks the identity token it returns.

**Turn it on** in `pam-native.json`, and add the "Sign in with Apple" capability to the App ID and its provisioning profile in the Apple Developer portal:

```json
{
    "plugins": {
        "credentials": { "appleSignIn": true }
    }
}
```

Only then does the app carry the `com.apple.developer.applesignin` entitlement and the code that calls `AuthenticationServices`. An app that installs the plugin for Restore Credentials alone gets neither, so its provisioning profile needs no new capability.

```php
use Pam\Credentials\AppleCredential;
use Pam\Credentials\AppleCredentialState;
use Pam\Credentials\AppleSignInException;
use Pam\Credentials\Credentials;

// 1. Sign in: a nonce from your server, its SHA-256 to Apple.
$nonce = $api->post('/auth/apple/nonce')['nonce'];
Credentials::signInWithApple(hash('sha256', $nonce))
    ->then(fn (AppleCredential $apple) => $api->post('/auth/apple', [
        'identityToken' => $apple->identityToken,
        'nonce' => $nonce,
        // Apple sends the name and email on the first sign-in only: keep them now.
        'givenName' => $apple->givenName,
        'familyName' => $apple->familyName,
    ]))
    ->catch(function (AppleSignInException $error): void {
        if ($error->reason !== Credentials::ERROR_CANCELLED) {
            showSignInError();
        }
    });

// 2. On every start of a signed-in user: did they revoke the app in Settings?
Credentials::appleCredentialState($appleUserId)
    ->then(function (AppleCredentialState $state): void {
        if ($state !== AppleCredentialState::Authorized) {
            signOut();
        }
    });
```

| Method | Fulfills with | Notes |
| --- | --- | --- |
| `Credentials::signInWithApple(string $nonce, array $scopes = ['email', 'fullName'])` | `AppleCredential` | `$nonce` (16 to 512 printable ASCII characters) is copied into the token's `nonce` claim. `$scopes` is a list of `Credentials::SCOPE_EMAIL` and `Credentials::SCOPE_FULL_NAME` |
| `Credentials::appleCredentialState(string $user)` | `AppleCredentialState` | `Authorized`, `Revoked`, `NotFound` or `Transferred`. `$user` is `AppleCredential::$user` |

`AppleCredential` has `user` (stable for your team), `identityToken` (JWT for your server), `authorizationCode` (single use, five minutes, for Apple's token endpoint), `email`, `givenName` and `familyName` (first sign-in only, otherwise `null`; the email can be a private relay address) and `realUserStatus` (`AppleRealUserStatus::LikelyReal`, `Unknown` or `Unsupported`). The token and the code are `#[SensitiveParameter]`, so they stay out of stack traces. Trust none of the fields until the server has verified the token.

Rejections are `AppleSignInException`s with a `reason`; the message never carries Apple's text:

| `reason` (class) | When |
| --- | --- |
| `unsupported` (`AppleSignInUnsupported`) | Android (use Apple's web flow through `pam-native-auth-session`), a build without the plugin, or an app without `plugins.credentials.appleSignIn` |
| `cancelled` (`AppleSignInError`) | The user closed Apple's sheet |
| `busy` (`AppleSignInError`) | Another Sign in with Apple of the app is still on screen |
| `notInteractive` (`AppleSignInError`) | Apple needed the user and could not show the sheet |
| `failed` (`AppleSignInError`) | Apple refused or failed the request |
| `invalidResponse` (`AppleSignInError`) | The native module answered outside its contract |
| `unexpectedError` (`AppleSignInError`) | Anything else, including what iOS answers when the app lacks the entitlement (the capability is missing from the provisioning profile) or no Apple Account is signed in on the device |

**Server.** Check the identity token's RS256 signature against [Apple's keys](https://appleid.apple.com/auth/keys), `iss` (`https://appleid.apple.com`), `aud` (your bundle identifier), `exp`, and `nonce` (the SHA-256 of a nonce you issued and accept once). [`examples/server/AppleSignInServer.php`](examples/server/AppleSignInServer.php) does that with [`firebase/php-jwt`](https://packagist.org/packages/firebase/php-jwt) 7 (also what Nimbus's `JwtCodec` uses) and a table of single-use nonces; copy it into your backend:

```sh
pam composer require firebase/php-jwt:^7.3 guzzlehttp/guzzle symfony/cache
```

```php
use Firebase\JWT\CachedKeySet;
use GuzzleHttp\Client;
use GuzzleHttp\Psr7\HttpFactory;
use Symfony\Component\Cache\Adapter\FilesystemAdapter;

$nonces = new AppleSignInNonces($pdo);
$apple = new AppleIdentityToken(
    new CachedKeySet(AppleIdentityToken::KEYS_URL, new Client(), new HttpFactory(), new FilesystemAdapter(), expiresAfter: 3600, rateLimit: true),
    'com.example.app',
);

// POST /auth/apple/nonce
return ['nonce' => $nonces->issue()];

// POST /auth/apple
$user = $nonces->consume($nonce) ? $apple->verify($identityToken, $nonce) : null;
if ($user === null) {
    return response(status: 401);
}
// $user is Apple's `sub`: find or create the account that has it, and open a session.
```

The nonce is consumed before the token is checked, so a failed attempt cannot be retried with the same nonce. `/auth/apple/nonce` runs before sign-in, so anyone can call it: `issue()` deletes the expired nonces before it stores a new one, and you should rate limit that endpoint per client. A token copied from a device is useless without its nonce, which never reaches Apple. The tests of this repository run the recipe against a local key set: it accepts a valid token and refuses another issuer, audience, nonce, an expired token, another key, an unknown `kid`, `alg: none` and HS256.

**Testing in an app.** Apple's sheet needs a device or simulator signed in to an Apple Account, and a provisioning profile with the capability. In PHP tests, fake the bridge: `$bridge->succeed(RestoreCredential::MODULE, 'appleSignIn', ['status' => 1, 'user' => '…', 'identityToken' => 'h.p.s', 'authorizationCode' => '…', 'realUserStatus' => 3])` fulfills with an `AppleCredential`, and `['status' => 3, 'error' => 'cancelled']` rejects. The wire contract is in [`pam-native.idl.json`](pam-native.idl.json).

<a id="limits"></a>
## <picture><img src=".github/assets/icons/grid.svg" width="22" height="22" alt=""></picture> Limits and privacy

- **Restore on the first start.** Google also suggests restoring the session in the background during device setup (`BackupAgent.onRestoreFinished()`), before the app is opened. PHP does not run there, so this plugin restores on the first start, the fallback Google documents. Push notifications resume once the app has started and signed in.
- **Android 9+, Play services 24.22+.** Anything older answers `unsupported`. Phones, tablets and foldables only: Google does not restore across device categories.
- **One restore key per app** on a device. With several accounts in the app, save it for the main one.
- **iOS** answers `unsupported` to Restore Credentials: the Keychain, with iCloud Keychain or an encrypted backup, already carries an app's sign-in to a new iPhone.
- **Sign in with Apple is iOS only.** On Android, `Credentials::signInWithApple()` rejects with `unsupported`: use Apple's web flow through `pam-native-auth-session`. Apple sends the email and name on the first sign-in only, and a user who hides their email gets a private relay address.
- **No permission is added.** `androidx.credentials` 1.6.0 pulls `androidx.biometric`, whose manifest asks for `USE_BIOMETRIC` and `USE_FINGERPRINT`; Restore Credentials never shows a biometric prompt, so the plugin's manifest removes both. An app that declares them in `android.permissions` keeps them. The merged manifest gains Play services' own components (`CredentialProviderMetadataHolder`, the Credential Manager's hidden activities, `SignInHubActivity`, `GoogleApiActivity`, none exported, and `RevocationBoundService`, exported only to holders of Google's `REVOCATION_NOTIFICATION` permission).
- **Privacy:** the plugin logs nothing and sends nothing on its own; the JSON goes only to the PHP code that asked. Nothing runs in the background.

<a id="testing"></a>
## <picture><img src=".github/assets/icons/code.svg" width="22" height="22" alt=""></picture> Testing

**In your app's PHP tests**, fake the bridge with [`pushinbr/pam-native-testing`](https://github.com/push-in/pam-native-testing):

```php
use Pam\Credentials\RestoreCredential;
use Pam\Native\Modules\NativeModules;
use Pam\Native\Testing\FakeNativeModuleTransport;

$bridge = new FakeNativeModuleTransport();
$bridge->succeed(RestoreCredential::MODULE, 'get', ['status' => 1, 'value' => '{"id":"..."}']);
$bridge->succeed(RestoreCredential::MODULE, 'save', ['status' => 3, 'error' => 'e2eeUnavailable']);
NativeModules::useTransport($bridge);
// get() now fulfills with the JSON (['status' => 1] alone is "no restore key");
// save() rejects with a RestoreCredentialError.
```

`status` is 1 (done, with `value`), 2 (unsupported) or 3 (failed), with `error`: the wire contract in [`pam-native.idl.json`](pam-native.idl.json).

**A real move to a new device** cannot happen in an emulator. Two Android 9+ devices with Play services 24.22+ (physical, or emulators with Google Play images) and a debug build of the app:

1. On the old device, sign in so the app calls `save()`; check that your server stored the key.
2. **Device-to-device:** factory-reset or wipe the new device and, in its setup, copy data from the old one by cable or Wi-Fi; or, with `$cloudBackup`, set a screen lock and turn on Android backup on the old device, run `adb shell bmgr backupnow --all`, and restore that backup in the new device's setup.
3. Install the same build (same signing key) on the new device and open it: `get()` must fulfill with an assertion, and your server must open the session without a sign-in screen.
4. Sign out on the new device (`clear()`), close and reopen the app: `get()` fulfills with `null`.

Google's [testing guide](https://developer.android.com/identity/sign-in/test-restore-credentials) covers Android Studio's Backup and Restore tool for the same flows.

**This repository's CI** runs the PHP contracts (every success and error path through the fake bridge, and the option checks), PHPStan level 9 and Plugin Kit conformance; compiles, lints and unit-tests the Android module (the real `androidx.credentials` exception types against the PHP reasons); runs the real module on API 34 and API 36 emulators (with Play services 24.22+ the whole cycle, save, get the same credential with the server's challenge, clear; below that a typed `unsupported`); type-checks the iOS module against the PamNative Swift package, and runs the iOS module's contracts on Linux: every Sign in with Apple outcome (fields, cancel, each `ASAuthorizationError` code, a busy sheet, the four credential states) through a fake of `AuthenticationServices`; and runs the [server recipe](#apple) against a local JWKS.

<a id="platform-support"></a>
## <picture><img src=".github/assets/icons/grid.svg" width="22" height="22" alt=""></picture> Platform support

| Platform | Support | Notes |
| --- | --- | --- |
| Android | API 26+ (works on 28+) | `androidx.credentials` 1.6.0 with `credentials-play-services-auth`; needs Google Play services 24.22+ |
| iOS | 15.0+ | Sign in with Apple with `plugins.credentials.appleSignIn`; Restore Credentials answers `unsupported` |
| PAM Native | 1.59.2 to < 2.0.0 | From `pam-native.plugin.json` (1.59.2 adds entitlements per option); PHP 8.5+ |

Required PAM Native capabilities: `runtime.modules.v1`, `wire.binary.v1`. Out of scope: background restore during device setup, Sign in with Google, passkeys the user manages, and web or Custom Tabs sessions.

<a id="evaluated-packages"></a>
## <picture><img src=".github/assets/icons/book.svg" width="22" height="22" alt=""></picture> Evaluated packages

| Package | Version and date | License | Used? |
| --- | --- | --- | --- |
| [`androidx.credentials:credentials`](https://developer.android.com/jetpack/androidx/releases/credentials) | 1.6.0, 2026-04-08 (Google Maven; 1.7.0 is alpha) | Apache-2.0 | **Yes**, the official Credential Manager API. Restore Credentials needs 1.5.0+. No OSV advisory (2026-12-10). Pulls `androidx.biometric` 1.1.0, whose two permissions the plugin removes (see [Limits](#limits)) |
| [`androidx.credentials:credentials-play-services-auth`](https://developer.android.com/jetpack/androidx/releases/credentials) | 1.6.0, 2026-04-08 | Apache-2.0 | **Yes**: the provider that hands restore keys to Play services (Block Store). Pulls `play-services-auth` 21.1.1, `play-services-auth-blockstore` 16.4.0, `play-services-fido` 21.0.0, `googleid` 1.1.0 and `play-services-identity-credentials` 16.0.0-alpha08 (Google's own pin in the stable 1.6.0). No OSV advisory |
| [`expo-restore-credentials`](https://www.npmjs.com/package/expo-restore-credentials) | 0.1.1, 2026-10-30 (npm, 270 downloads from 2026-11-09 to 2026-12-08, one maintainer, three releases on one day) | MIT | No: an Expo module for React Native. Read to compare the API surface (create, get and clear over the same `androidx.credentials` calls) |
| [`org.json:json`](https://central.sonatype.com/artifact/org.json/json) | 20260814, 2026-08-14 (Maven Central) | Public Domain | **Test only** (`testImplementation` in `android/build.gradle.kts`, never in the app): Android's `org.json` is a stub in JVM unit tests, and the module reads `user.id` with it. The release fixes the three OSV advisories (GHSA-4jq9-2xhw-jpx7, GHSA-3vqj-43w4-2q58, GHSA-ghc9-756g-vrcv, fixed in 20260719); the pam-native plugin guide uses the same artifact for plugin tests |
| [`firebase/php-jwt`](https://packagist.org/packages/firebase/php-jwt) | 7.3.0, 2026-12-09 (Packagist, about 29 million downloads a month, maintained by Google) | BSD-3-Clause | **Development only** (`require-dev`, for the tests of the server recipe), and what the recipe asks your backend to install. JWK sets with `alg`, `CachedKeySet` over PSR-18 and PSR-6. Advisories only below 7.0.0 (Packagist, 2026-12-15). Nimbus's `JwtCodec` uses it too, but it does not expose the `nonce` claim, so the recipe calls the library directly |
| [`web-token/jwt-library`](https://packagist.org/packages/web-token/jwt-library) | 4.3.1, 2026-12-04 | MIT | No: also correct, but the PAM ecosystem already depends on `firebase/php-jwt` through Nimbus |
| [`expo-apple-authentication`](https://www.npmjs.com/package/expo-apple-authentication) | npm | MIT | No: the Expo module for React Native. Read to compare the API surface (scopes, nonce, `realUserStatus`, credential state) |
| [`web-auth/webauthn-lib`](https://packagist.org/packages/web-auth/webauthn-lib) | 5.3.18 | MIT | Not a dependency: the server side, through `pushinbr/nimbus-2fa`'s `Passkeys` (see [Server](#server)). Accepts `android:apk-key-hash:` origins |

Packagist searches for "restore credentials" and "credential manager" (2026-12-10) found nothing that runs on a device, and npm only the Expo module above: the client side needs Android's API, so this plugin is a thin adapter over it.

<a id="docs"></a>
## <picture><img src=".github/assets/icons/book.svg" width="22" height="22" alt=""></picture> Docs

- [Restore Credentials](https://developer.android.com/identity/sign-in/restore-credentials) and [its implementation guide](https://developer.android.com/identity/sign-in/restore-credentials-implementation)
- [Google Play's 2027 technical requirements](https://support.google.com/googleplay/android-developer/answer/17492799)
- [PAM Native overview](https://pamphp.com/native/overview/)
- [Changelog](CHANGELOG.md)
- [Report an issue](https://github.com/push-in/pam-native-credentials/issues)

<a id="pam-ecosystem"></a>
## <picture><img src=".github/assets/icons/plug.svg" width="22" height="22" alt=""></picture> Part of the PAM ecosystem

<p align="center"><picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/pam-wordmark-dark.svg">
  <img src=".github/assets/pam-wordmark-light.svg" height="56" alt="PAM">
</picture></p>

PAM runs PHP natively on servers, desktops and phones. This repository is one piece of it.

| [**PAM**](https://github.com/push-in/pam) | [**PAM Desktop**](https://github.com/push-in/pam-desktop) | [**PAM Native**](https://github.com/push-in/pam-native) | [**Ecosystem**](https://github.com/push-in/pam#ecosystem) |
| --- | --- | --- | --- |
| the runtime and CLI | native desktop apps in PHP | native Android and iOS apps in PHP | every official package and plugin |

<sub>Docs: [pamphp.com](https://pamphp.com/introduction/) · [Issues](https://github.com/push-in/pam-native-credentials/issues)</sub>

<p align="center"><sub><a href="LICENSE">Apache License 2.0</a> · Made in Brazil by Pushin</sub></p>
