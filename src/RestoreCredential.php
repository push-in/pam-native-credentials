<?php

declare(strict_types=1);

namespace Pam\Credentials;

use Closure;
use InvalidArgumentException;
use JsonException;
use Pam\Native\Async\Promise;
use Pam\Native\Async\PromiseState;
use Pam\Native\Async\Thenable;
use Pam\Native\Modules\NativeModuleException;
use Pam\Native\Modules\NativeModuleResult;
use Pam\Native\Modules\NativeModules;

/**
 * Restore Credentials (Android Credential Manager): a WebAuthn key, kept by
 * Google Play services on the device and, by default, in the user's
 * end-to-end encrypted backup, that signs the user back in without a tap
 * after they move to a new Android device. Google Play requires this from
 * April 2027 for every app with a sign-in.
 *
 * - save() after each sign-in, with your server's registration options;
 * - get() on the first start of the app, with your server's authentication
 *   options: a credential there means the user came from another device;
 * - clear() on sign-out.
 *
 * Every method returns a Thenable that rejects with a
 * RestoreCredentialUnsupported (iOS, Android 8, no Play services, Play
 * services older than 24.22) or a RestoreCredentialError. The JSON the plugin returns is
 * the platform's WebAuthn response, for your server to verify.
 */
final class RestoreCredential
{
    /** Native module name of the Android implementation. */
    public const string MODULE = 'credentials';

    /** WebAuthn options are a few hundred bytes; anything this large is not one. */
    public const int MAX_REQUEST_JSON_LENGTH = 65_536;

    /** No Restore Credentials on this device or in this build (see RestoreCredentialUnsupported). */
    public const string ERROR_UNSUPPORTED = 'unsupported';

    /**
     * save() with the cloud backup on, on a device that cannot encrypt the
     * backup end to end (no screen lock, or no Google account backup).
     */
    public const string ERROR_E2EE_UNAVAILABLE = 'e2eeUnavailable';

    /** Play services refused the options (for example a relying party the app is not linked to). */
    public const string ERROR_INVALID_REQUEST = 'invalidRequest';

    /** The call was interrupted before it finished; retrying later can work. */
    public const string ERROR_INTERRUPTED = 'interrupted';

    /** The call was cancelled before it finished. */
    public const string ERROR_CANCELLED = 'cancelled';

    /** The native module answered outside its contract. */
    public const string ERROR_INVALID_RESPONSE = 'invalidResponse';

    /** The platform failed in a way the native module does not map. */
    public const string ERROR_UNEXPECTED = 'unexpectedError';

    private function __construct()
    {
    }

    /**
     * Creates the restore credential for the signed-in user, replacing the
     * app's previous one (an app has one at a time).
     *
     * @param string $requestJson your server's WebAuthn registration options
     *                            (PublicKeyCredentialCreationOptionsJSON), with
     *                            `challenge`, `rp.id`, `user.id` (unpadded base64url
     *                            of 1 to 64 bytes) and `pubKeyCredParams` with ES256
     *                            (`alg` -7): Play services makes P-256 keys
     * @param bool $cloudBackup whether Play services also keeps it in the user's
     *                          end-to-end encrypted cloud backup; without it, only
     *                          a device-to-device transfer restores it
     * @return Thenable<string> fulfills with the registration response JSON
     *                          (RegistrationResponseJSON) for your server to verify and keep
     */
    public static function save(string $requestJson, bool $cloudBackup = true): Thenable
    {
        self::assertOptions($requestJson, creation: true);

        return self::call(
            'save',
            ['requestJson' => $requestJson, 'cloudBackup' => $cloudBackup],
            static fn (mixed $value): string => self::json($value),
        );
    }

    /**
     * Signs with the restore credential, if this device has one: Play
     * services moved it from the user's previous device.
     *
     * @param string $requestJson your server's WebAuthn authentication options
     *                            (PublicKeyCredentialRequestOptionsJSON), with
     *                            `challenge` and `rpId`
     * @return Thenable<string|null> fulfills with the authentication response JSON
     *                               (AuthenticationResponseJSON) for your server to verify, or
     *                               null when the device has no restore credential
     */
    public static function get(string $requestJson): Thenable
    {
        self::assertOptions($requestJson, creation: false);

        return self::call(
            'get',
            ['requestJson' => $requestJson],
            static fn (mixed $value): ?string => $value === null ? null : self::json($value),
        );
    }

    /**
     * Deletes the app's restore credential from the device and from the
     * backup, for a sign-out. Clearing when there is none succeeds.
     *
     * @return Thenable<null> fulfills with null
     */
    public static function clear(): Thenable
    {
        return self::call('clear', [], static fn (): null => null);
    }

    /** Refuses, before anything reaches the device, JSON that cannot be WebAuthn options. */
    private static function assertOptions(string $json, bool $creation): void
    {
        $kind = $creation ? 'registration' : 'authentication';
        if ($json === '' || strlen($json) > self::MAX_REQUEST_JSON_LENGTH) {
            throw new InvalidArgumentException("The {$kind} options are a JSON object of at most ".self::MAX_REQUEST_JSON_LENGTH.' bytes.');
        }
        try {
            $options = json_decode($json, true, 32, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw new InvalidArgumentException("The {$kind} options are not valid JSON.");
        }
        if (!is_array($options) || array_is_list($options)) {
            throw new InvalidArgumentException("The {$kind} options are a JSON object.");
        }
        $userId = $creation ? self::member($options, 'user', 'id') : null;
        $required = $creation
            ? ['challenge' => $options['challenge'] ?? null, 'rp.id' => self::member($options, 'rp', 'id'), 'user.id' => $userId]
            : ['challenge' => $options['challenge'] ?? null, 'rpId' => $options['rpId'] ?? null];
        foreach ($required as $name => $value) {
            if (!is_string($value) || $value === '') {
                throw new InvalidArgumentException("The {$kind} options need a non-empty `{$name}` string.");
            }
        }
        if (!self::isBase64Url($required['challenge'])) {
            throw new InvalidArgumentException("The {$kind} options' `challenge` is unpadded base64url.");
        }
        if ($creation) {
            if (!self::isBase64Url($userId) || strlen(self::decodeBase64Url($userId)) > 64) {
                throw new InvalidArgumentException('The registration options\' `user.id` is unpadded base64url of 1 to 64 bytes.');
            }
            $algorithms = $options['pubKeyCredParams'] ?? null;
            if (!is_array($algorithms) || $algorithms === [] || !array_is_list($algorithms)) {
                throw new InvalidArgumentException('The registration options need a non-empty `pubKeyCredParams` list.');
            }
        }
    }

    /** @phpstan-assert-if-true string $value */
    private static function isBase64Url(mixed $value): bool
    {
        return is_string($value) && preg_match('/^[A-Za-z0-9_-]+$/D', $value) === 1 && strlen($value) % 4 !== 1;
    }

    private static function decodeBase64Url(string $value): string
    {
        return (string) base64_decode(strtr($value, '-_', '+/'), true);
    }

    /** @param array<array-key, mixed> $options */
    private static function member(array $options, string $object, string $key): mixed
    {
        $value = $options[$object] ?? null;

        return is_array($value) ? ($value[$key] ?? null) : null;
    }

    /**
     * @template V
     * @param array<string, string|int|float|bool> $payload
     * @param Closure(mixed): V $accept the fulfilled value from the answer's `value`;
     *                                  throws InvalidArgumentException outside the contract
     * @return Promise<V>
     */
    private static function call(string $method, array $payload, Closure $accept): Promise
    {
        /** @var Promise<V> $promise resolved only with what $accept returns */
        $promise = new Promise();
        NativeModules::call(
            self::MODULE,
            $method,
            $payload,
            static function (NativeModuleResult $result) use ($promise, $accept): void {
                try {
                    $values = $result->values();
                    $status = $values['status'] ?? null;
                    $status = is_int($status) ? RestoreCredentialStatus::tryFrom($status) : null;
                    if ($status === null) {
                        throw new InvalidArgumentException('Unknown restore credential answer status.');
                    }
                    if ($status === RestoreCredentialStatus::Done) {
                        self::settle($promise, $accept($values['value'] ?? null));

                        return;
                    }
                    $reason = $values['error'] ?? null;
                    if (!is_string($reason)) {
                        throw new InvalidArgumentException('A failed answer has an error name.');
                    }
                    self::fail($promise, $status === RestoreCredentialStatus::Unsupported
                        ? new RestoreCredentialUnsupported($reason)
                        : new RestoreCredentialError($reason));
                } catch (InvalidArgumentException) {
                    self::fail($promise, new RestoreCredentialError(self::ERROR_INVALID_RESPONSE));
                }
            },
            // iOS, or a host built without the plugin: there is no `credentials` module.
            static function (NativeModuleException $failure) use ($promise): void {
                self::fail($promise, new RestoreCredentialUnsupported(self::ERROR_UNSUPPORTED));
            },
        );

        return $promise;
    }

    /** The platform's WebAuthn response: a JSON object, passed on byte for byte. */
    private static function json(mixed $value): string
    {
        if (!is_string($value) || $value === '' || !json_validate($value) || !str_starts_with(ltrim($value), '{')) {
            throw new InvalidArgumentException('The answer is not a JSON object.');
        }

        return $value;
    }

    /**
     * @template V
     * @param Promise<V> $promise
     * @param V $value
     */
    private static function settle(Promise $promise, mixed $value): void
    {
        if ($promise->state() === PromiseState::Pending) {
            $promise->resolve($value);
        }
    }

    /**
     * @template V
     * @param Promise<V> $promise
     */
    private static function fail(Promise $promise, RestoreCredentialException $error): void
    {
        if ($promise->state() === PromiseState::Pending) {
            $promise->reject($error);
        }
    }
}
