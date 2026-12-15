<?php

declare(strict_types=1);

namespace Pam\Credentials;

use Closure;
use InvalidArgumentException;
use Pam\Native\Async\Promise;
use Pam\Native\Async\PromiseState;
use Pam\Native\Async\Thenable;
use Pam\Native\Modules\NativeModuleException;
use Pam\Native\Modules\NativeModuleResult;
use Pam\Native\Modules\NativeModules;

/**
 * Sign in with Apple on iOS (AuthenticationServices). The App Store asks
 * for it when an app offers another social sign-in (App Review Guideline
 * 4.8).
 *
 * - signInWithApple() shows Apple's sheet and fulfills with an
 *   AppleCredential: send its identityToken to your server, which verifies
 *   it against Apple's keys and the nonce it issued;
 * - appleCredentialState() tells whether the user still authorizes the app,
 *   so it can sign out when they revoke it in Settings.
 *
 * The app turns it on with `plugins.credentials.appleSignIn: true` in
 * pam-native.json, which also gives it the Sign in with Apple entitlement.
 * Every method rejects with an AppleSignInUnsupported on Android, in a host
 * built without the plugin and when the option is off, and with an
 * AppleSignInError when Apple's sheet fails or is cancelled.
 */
final class Credentials
{
    /** Scope that asks for the user's email (real or relayed), on the first sign-in only. */
    public const string SCOPE_EMAIL = 'email';

    /** Scope that asks for the user's name, on the first sign-in only. */
    public const string SCOPE_FULL_NAME = 'fullName';

    /** Android, a host without the plugin, or an app without the appleSignIn option. */
    public const string ERROR_UNSUPPORTED = 'unsupported';

    /** The user closed Apple's sheet. */
    public const string ERROR_CANCELLED = 'cancelled';

    /** Apple's sheet needed the user, and the request did not allow it. */
    public const string ERROR_NOT_INTERACTIVE = 'notInteractive';

    /** Another Sign in with Apple of this app is still on screen. */
    public const string ERROR_BUSY = 'busy';

    /** Apple refused or failed the request (failed, notHandled or invalidResponse in AuthenticationServices). */
    public const string ERROR_FAILED = 'failed';

    /** The native module answered outside its contract. */
    public const string ERROR_INVALID_RESPONSE = 'invalidResponse';

    /**
     * Any other failure. AuthenticationServices also answers this (its
     * `unknown` code) when the app lacks the Sign in with Apple entitlement
     * or the device has no Apple Account signed in.
     */
    public const string ERROR_UNEXPECTED = 'unexpectedError';

    /** Nonces and Apple user identifiers are short printable ASCII. */
    private const string TOKEN_PATTERN = '/^[\x21-\x7E]+$/D';

    private const int MIN_NONCE_LENGTH = 16;

    private const int MAX_NONCE_LENGTH = 512;

    private const int MAX_USER_LENGTH = 256;

    private function __construct()
    {
    }

    /**
     * Shows Apple's Sign in with Apple sheet.
     *
     * @param string $nonce what Apple copies into the identity token's `nonce`
     *                      claim: the SHA-256 (hex) of a random value your
     *                      server issued for this sign-in and accepts once; 16
     *                      to 512 printable ASCII characters
     * @param list<string> $scopes self::SCOPE_EMAIL and/or self::SCOPE_FULL_NAME;
     *                             Apple shares them on the user's first sign-in
     *                             in the app only
     * @return Thenable fulfills with an AppleCredential
     */
    public static function signInWithApple(string $nonce, array $scopes = [self::SCOPE_EMAIL, self::SCOPE_FULL_NAME]): Thenable
    {
        $length = strlen($nonce);
        if ($length < self::MIN_NONCE_LENGTH || $length > self::MAX_NONCE_LENGTH || preg_match(self::TOKEN_PATTERN, $nonce) !== 1) {
            throw new InvalidArgumentException('The nonce is 16 to 512 printable ASCII characters, such as the SHA-256 hex of a value your server issued.');
        }
        if (count($scopes) !== count(array_unique($scopes, SORT_REGULAR))) {
            throw new InvalidArgumentException('The scopes are listed once each.');
        }
        foreach ($scopes as $scope) {
            if ($scope !== self::SCOPE_EMAIL && $scope !== self::SCOPE_FULL_NAME) {
                throw new InvalidArgumentException('A scope is Credentials::SCOPE_EMAIL or Credentials::SCOPE_FULL_NAME.');
            }
        }

        return self::call(
            'appleSignIn',
            [
                'nonce' => $nonce,
                'email' => in_array(self::SCOPE_EMAIL, $scopes, true),
                'fullName' => in_array(self::SCOPE_FULL_NAME, $scopes, true),
            ],
            static fn (array $values): AppleCredential => AppleCredential::fromAnswer($values),
        );
    }

    /**
     * Whether $user still authorizes the app with their Apple Account. Ask on
     * every start: a user who revoked the app in Settings is signed out here.
     *
     * @param string $user AppleCredential::$user from the sign-in
     * @return Thenable fulfills with an AppleCredentialState
     */
    public static function appleCredentialState(string $user): Thenable
    {
        if ($user === '' || strlen($user) > self::MAX_USER_LENGTH || preg_match(self::TOKEN_PATTERN, $user) !== 1) {
            throw new InvalidArgumentException('An Apple user identifier is up to 256 printable ASCII characters.');
        }

        return self::call(
            'appleCredentialState',
            ['user' => $user],
            static function (array $values): AppleCredentialState {
                $state = $values['value'] ?? null;

                return (is_int($state) ? AppleCredentialState::tryFrom($state) : null)
                    ?? throw new InvalidArgumentException('Unknown Apple credential state.');
            },
        );
    }

    /**
     * @param array<string, string|int|float|bool> $payload
     * @param Closure(array<string, mixed>): mixed $accept the fulfilled value of a done answer;
     *                                                     throws InvalidArgumentException outside the contract
     */
    private static function call(string $method, array $payload, Closure $accept): Thenable
    {
        $promise = new Promise();
        NativeModules::call(
            RestoreCredential::MODULE,
            $method,
            $payload,
            static function (NativeModuleResult $result) use ($promise, $accept): void {
                try {
                    $values = $result->values();
                    $status = $values['status'] ?? null;
                    $status = is_int($status) ? RestoreCredentialStatus::tryFrom($status) : null;
                    if ($status === null) {
                        throw new InvalidArgumentException('Unknown Sign in with Apple answer status.');
                    }
                    if ($status === RestoreCredentialStatus::Done) {
                        self::settle($promise, $accept($values));

                        return;
                    }
                    $reason = $values['error'] ?? null;
                    if (!is_string($reason)) {
                        throw new InvalidArgumentException('A failed answer has an error name.');
                    }
                    self::fail($promise, $status === RestoreCredentialStatus::Unsupported
                        ? new AppleSignInUnsupported($reason)
                        : new AppleSignInError($reason));
                } catch (InvalidArgumentException) {
                    self::fail($promise, new AppleSignInError(self::ERROR_INVALID_RESPONSE));
                }
            },
            // A host built without the plugin: there is no `credentials` module.
            static function (NativeModuleException $failure) use ($promise): void {
                self::fail($promise, new AppleSignInUnsupported(self::ERROR_UNSUPPORTED));
            },
        );

        return $promise;
    }

    private static function settle(Promise $promise, mixed $value): void
    {
        if ($promise->state() === PromiseState::Pending) {
            $promise->resolve($value);
        }
    }

    private static function fail(Promise $promise, AppleSignInException $error): void
    {
        if ($promise->state() === PromiseState::Pending) {
            $promise->reject($error);
        }
    }
}
