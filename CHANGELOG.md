# Changelog

All notable changes to this package are documented here. This project follows
[Semantic Versioning](https://semver.org/).

## Unreleased

### Added

- Sign in with Apple on iOS: `Credentials::signInWithApple($nonce, $scopes)`
  fulfills with an `AppleCredential` (user, identity token, authorization
  code, email and name on the first sign-in, real user status), and
  `Credentials::appleCredentialState($user)` with an `AppleCredentialState`
  (authorized, revoked, notFound, transferred). Failures are
  `AppleSignInError`s (`cancelled`, `busy`, `notInteractive`, `failed`,
  `unexpectedError`) or `AppleSignInUnsupported` (Android, no plugin, option
  off). The App Store asks for it next to any other social sign-in.
- The `appleSignIn` option (`plugins.credentials.appleSignIn` in
  `pam-native.json`): only apps that turn it on get the
  `com.apple.developer.applesignin` entitlement and the code that calls
  `AuthenticationServices` (`PAM_OPTION_APPLE_SIGN_IN`).
- `examples/server/AppleSignInServer.php`: identity token verification with
  `firebase/php-jwt` 7 (signature against Apple's keys, `iss`, `aud`, `exp`,
  `nonce`) and single-use nonces in one table, tested against a local key set.

### Changed

- Requires PAM Native 1.59.2 or later, the first core that merges an
  entitlements fragment per option.

## 0.1.1 - 2026-12-12

### Fixed

- PHPStan 2.1.0, the lowest version the package allows and the one the PAM
  ecosystem certification runs, reported `Offset 'user.id' might not exist`
  in `RestoreCredential` option validation. The registration `user.id` is now
  read once, before the required-member check. No behavior change.
- CI also runs PHPStan and the tests with `--prefer-lowest`, as the
  certification does.

## 0.1.0 - 2026-12-12

### Added

- `RestoreCredential::save()`, `RestoreCredential::get()` and
  `RestoreCredential::clear()`: Android's Restore Credentials
  (`androidx.credentials` 1.6.0 with `credentials-play-services-auth`), so a
  user who moves to a new Android device opens the app already signed in, as
  Google Play requires from April 2027. The WebAuthn JSON passes byte for byte
  both ways; `get()` fulfills with `null` when the device has no restore key.
- Options that cannot be WebAuthn options (not a JSON object, missing
  `challenge`, `rp.id`, `user.id`, `pubKeyCredParams` or `rpId`, a `user.id`
  that is not base64url of 1 to 64 bytes) are refused in PHP before Android
  sees them. The Android module checks `user.id` the same way, because Play
  services does not: 23.18 refused a numeric `user.id` and 25.26 saved it.
- Typed failures: `RestoreCredentialUnsupported` (iOS, Android 8, no Google
  Play services or older than 24.22, a build without the plugin) and
  `RestoreCredentialError` (`e2eeUnavailable`, `invalidRequest`,
  `interrupted` with `isRetryable()`, `cancelled`, `invalidResponse`,
  `unexpectedError`). Messages never carry the platform's text.
- No permission: the plugin's manifest removes the `USE_BIOMETRIC` and
  `USE_FINGERPRINT` that `androidx.biometric` (pulled by
  `androidx.credentials`) would add. No background work.
