# Changelog

All notable changes to this package are documented here. This project follows
[Semantic Versioning](https://semver.org/).

## Unreleased

### Fixed

- `RestoreCredential` passes PHPStan 2.1.0, the lowest release `^2.1` allows,
  which the PAM ecosystem certification installs with `--prefer-lowest`: it
  reported `Offset 'user.id' might not exist` on the options check, so 0.1.0
  failed the certification. The check refuses the same options as before.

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
