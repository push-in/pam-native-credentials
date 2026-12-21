<?php

declare(strict_types=1);

require dirname(__DIR__).'/vendor/autoload.php';

use Pam\Credentials\AppleCredential;
use Pam\Credentials\AppleCredentialState;
use Pam\Credentials\AppleRealUserStatus;
use Pam\Credentials\AppleSignInError;
use Pam\Credentials\AppleSignInException;
use Pam\Credentials\AppleSignInUnsupported;
use Pam\Credentials\Credentials;
use Pam\Credentials\CredentialsPluginProvider;
use Pam\Credentials\RestoreCredential;
use Pam\Credentials\RestoreCredentialError;
use Pam\Credentials\RestoreCredentialException;
use Pam\Credentials\RestoreCredentialStatus;
use Pam\Credentials\RestoreCredentialUnsupported;
use Pam\Native\Async\Thenable;
use Pam\Native\ModuleResultStatus;
use Pam\Native\Modules\NativeModuleResult;
use Pam\Native\Modules\NativeModules;
use Pam\Native\Plugin\PluginProvider;
use Pam\Native\PluginKit\ManifestValidator;
use Pam\Native\Testing\FakeNativeModuleTransport;
use Pam\Native\Tooling\MobileRuntimeAudit;

final class Tally
{
    public static int $passed = 0;
    public static int $failed = 0;
}

function check(string $name, Closure $test): void
{
    try {
        $test();
        ++Tally::$passed;
    } catch (Throwable $error) {
        ++Tally::$failed;
        fwrite(STDERR, "FAIL {$name}: ".$error::class.': '.$error->getMessage()."\n");
    }
}

function same(mixed $expected, mixed $actual, string $what = 'value'): void
{
    if ($expected !== $actual) {
        throw new RuntimeException($what.': expected '.var_export($expected, true).', got '.var_export($actual, true));
    }
}

/**
 * @param array<array-key, mixed> $expected
 * @param array<array-key, mixed> $actual
 */
function sameKeys(array $expected, array $actual, string $what): void
{
    ksort($expected);
    ksort($actual);
    same($expected, $actual, $what);
}

function throws(string $class, Closure $test): void
{
    try {
        $test();
    } catch (Throwable $error) {
        if ($error instanceof $class) {
            return;
        }
        throw new RuntimeException("expected {$class}, got ".$error::class.': '.$error->getMessage(), 0, $error);
    }
    throw new RuntimeException("expected {$class}, nothing was thrown");
}

/** The fulfilled value of a settled Thenable; fails on a rejection or a pending promise. */
function fulfilled(Thenable $promise): mixed
{
    $settled = false;
    $value = null;
    $promise->then(
        static function (mixed $result) use (&$settled, &$value): void {
            $settled = true;
            $value = $result;
        },
        static function (Throwable $error): never {
            throw new RuntimeException('the call rejected: '.$error::class.' '.$error->getMessage(), 0, $error);
        },
    );
    if (!$settled) {
        throw new RuntimeException('the call did not fulfill (state '.$promise->state()->name.')');
    }

    return $value;
}

/** The rejection of a settled Thenable; fails when it fulfilled or is pending. */
function rejection(Thenable $promise): RestoreCredentialException
{
    $reason = null;
    $promise->then(
        static function (mixed $value): never {
            throw new RuntimeException('the call fulfilled with '.var_export($value, true));
        },
        static function (Throwable $error) use (&$reason): void {
            $reason = $error;
        },
    );
    if (!$reason instanceof RestoreCredentialException) {
        throw new RuntimeException('the call did not reject with an RestoreCredentialException (state '.$promise->state()->name.')');
    }

    return $reason;
}

function fake(): FakeNativeModuleTransport
{
    $transport = new FakeNativeModuleTransport();
    NativeModules::useTransport($transport);

    return $transport;
}

/** @return array<string, string|int|float|bool> */
function sentPayload(FakeNativeModuleTransport $transport): array
{
    $call = $transport->lastCall() ?? throw new RuntimeException('no native call was made');

    return (new NativeModuleResult(ModuleResultStatus::Success, $call->payload))->values();
}

/**
 * One native answer to $method.
 *
 * @param array<string, string|int|float|bool> $values
 */
function answered(string $method, array $values, Closure $call): Thenable
{
    $transport = fake();
    $transport->succeed(RestoreCredential::MODULE, $method, $values);
    $promise = $call();
    $transport->assertSatisfied();

    return $promise;
}

function b64url(string $bytes): string
{
    return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
}

/**
 * Registration options as nimbus-2fa's Passkeys::registrationOptions() makes them.
 *
 * @param array<string, mixed> $override
 */
function registration(array $override = []): string
{
    return json_encode(array_replace([
        'rp' => ['name' => 'Example', 'id' => 'example.com'],
        'user' => ['name' => 'ana@example.com', 'id' => b64url(random_bytes(32)), 'displayName' => 'Ana'],
        'challenge' => b64url(random_bytes(32)),
        'pubKeyCredParams' => [['type' => 'public-key', 'alg' => -7], ['type' => 'public-key', 'alg' => -257]],
        'attestation' => 'none',
        'authenticatorSelection' => ['residentKey' => 'required', 'requireResidentKey' => true, 'userVerification' => 'required'],
    ], $override), JSON_THROW_ON_ERROR);
}

/** @param array<string, mixed> $override */
function authentication(array $override = []): string
{
    return json_encode(array_replace(['challenge' => b64url(random_bytes(32)), 'rpId' => 'example.com', 'allowCredentials' => []], $override), JSON_THROW_ON_ERROR);
}

const REGISTRATION_RESPONSE = '{"id":"Y3JlZA","rawId":"Y3JlZA","type":"public-key","response":{"clientDataJSON":"e30","attestationObject":"o2Nm"}}';
const AUTHENTICATION_RESPONSE = '{"id":"Y3JlZA","rawId":"Y3JlZA","type":"public-key","response":{"clientDataJSON":"e30","authenticatorData":"YQ","signature":"c2ln","userHandle":"dQ"}}';

$methods = [
    'save' => static fn (): Thenable => RestoreCredential::save(registration()),
    'get' => static fn (): Thenable => RestoreCredential::get(authentication()),
    'clear' => static fn (): Thenable => RestoreCredential::clear(),
];

check('save sends the options as given, backs up to the cloud by default and fulfills with the registration response', static function (): void {
    $transport = fake();
    $options = registration();
    $transport->succeed(RestoreCredential::MODULE, 'save', ['status' => 1, 'value' => REGISTRATION_RESPONSE]);
    same(REGISTRATION_RESPONSE, fulfilled(RestoreCredential::save($options)), 'response');
    sameKeys(['requestJson' => $options, 'cloudBackup' => true], sentPayload($transport), 'payload');

    $transport->succeed(RestoreCredential::MODULE, 'save', ['status' => 1, 'value' => REGISTRATION_RESPONSE]);
    fulfilled(RestoreCredential::save($options, cloudBackup: false));
    sameKeys(['requestJson' => $options, 'cloudBackup' => false], sentPayload($transport), 'payload without backup');
    $transport->assertSatisfied();
});

check('get fulfills with the authentication response, or null without a restore credential', static function (): void {
    $transport = fake();
    $options = authentication();
    $transport->succeed(RestoreCredential::MODULE, 'get', ['status' => 1, 'value' => AUTHENTICATION_RESPONSE]);
    same(AUTHENTICATION_RESPONSE, fulfilled(RestoreCredential::get($options)), 'response');
    same(['requestJson' => $options], sentPayload($transport), 'payload');

    $transport->succeed(RestoreCredential::MODULE, 'get', ['status' => 1]);
    same(null, fulfilled(RestoreCredential::get($options)), 'no credential');
    $transport->assertSatisfied();
});

check('clear sends nothing and fulfills with null', static function (): void {
    $transport = fake();
    $transport->succeed(RestoreCredential::MODULE, 'clear', ['status' => 1]);
    same(null, fulfilled(RestoreCredential::clear()));
    same([], sentPayload($transport), 'payload');
});

check('options that cannot be WebAuthn options are refused before any native call', static function (): void {
    $transport = fake();
    $bad = [
        'save empty' => static fn (): Thenable => RestoreCredential::save(''),
        'save not JSON' => static fn (): Thenable => RestoreCredential::save('{"challenge":'),
        'save a list' => static fn (): Thenable => RestoreCredential::save('[1,2]'),
        'save a string' => static fn (): Thenable => RestoreCredential::save('"x"'),
        'save too large' => static fn (): Thenable => RestoreCredential::save(registration(['pad' => str_repeat('a', RestoreCredential::MAX_REQUEST_JSON_LENGTH)])),
        'save too deep' => static fn (): Thenable => RestoreCredential::save(registration(['deep' => json_decode(str_repeat('[', 40).str_repeat(']', 40))])),
        'save no challenge' => static fn (): Thenable => RestoreCredential::save(registration(['challenge' => null])),
        'save padded challenge' => static fn (): Thenable => RestoreCredential::save(registration(['challenge' => 'YWJjZA=='])),
        'save standard base64 challenge' => static fn (): Thenable => RestoreCredential::save(registration(['challenge' => 'a+b/'])),
        'save no rp.id' => static fn (): Thenable => RestoreCredential::save(registration(['rp' => ['name' => 'Example']])),
        'save rp not an object' => static fn (): Thenable => RestoreCredential::save(registration(['rp' => 'example.com'])),
        'save numeric user.id' => static fn (): Thenable => RestoreCredential::save(registration(['user' => ['id' => 42, 'name' => 'a']])),
        'save user.id over 64 bytes' => static fn (): Thenable => RestoreCredential::save(registration(['user' => ['id' => b64url(random_bytes(65)), 'name' => 'a']])),
        'save no algorithms' => static fn (): Thenable => RestoreCredential::save(registration(['pubKeyCredParams' => []])),
        'save algorithms not a list' => static fn (): Thenable => RestoreCredential::save(registration(['pubKeyCredParams' => ['alg' => -7]])),
        'get empty' => static fn (): Thenable => RestoreCredential::get(''),
        'get no rpId' => static fn (): Thenable => RestoreCredential::get(authentication(['rpId' => ''])),
        'get no challenge' => static fn (): Thenable => RestoreCredential::get(authentication(['challenge' => null])),
        'get empty object' => static fn (): Thenable => RestoreCredential::get('{}'),
    ];
    foreach ($bad as $case => $call) {
        try {
            throws(InvalidArgumentException::class, $call);
        } catch (RuntimeException $error) {
            throw new RuntimeException("{$case}: {$error->getMessage()}");
        }
    }
    same([], $transport->calls(), 'native calls');
    // The limits themselves pass: 64-byte user handle, options right at the size limit.
    $transport->succeed(RestoreCredential::MODULE, 'save', ['status' => 1, 'value' => REGISTRATION_RESPONSE]);
    fulfilled(RestoreCredential::save(registration(['user' => ['id' => b64url(random_bytes(64)), 'name' => 'a']])));
    $options = registration();
    $padded = registration(['pad' => str_repeat('a', RestoreCredential::MAX_REQUEST_JSON_LENGTH - strlen($options) - 9)]);
    same(RestoreCredential::MAX_REQUEST_JSON_LENGTH, strlen($padded), 'padded length');
    $transport->succeed(RestoreCredential::MODULE, 'save', ['status' => 1, 'value' => REGISTRATION_RESPONSE]);
    fulfilled(RestoreCredential::save($padded));
});

check('no Play services, old Play services or Android 8 is a RestoreCredentialUnsupported', static function () use ($methods): void {
    foreach ($methods as $method => $call) {
        $error = rejection(answered($method, ['status' => 2, 'error' => RestoreCredential::ERROR_UNSUPPORTED], $call));
        same([RestoreCredentialUnsupported::class, RestoreCredential::ERROR_UNSUPPORTED], [$error::class, $error->reason], $method);
    }
});

check('iOS and hosts without the native module reject every call with unsupported', static function () use ($methods): void {
    foreach ($methods as $method => $call) {
        $transport = fake();
        $transport->fail(RestoreCredential::MODULE, $method, 'Unknown native module credentials');
        $error = rejection($call());
        same([RestoreCredentialUnsupported::class, RestoreCredential::ERROR_UNSUPPORTED], [$error::class, $error->reason], $method);
        same(false, str_contains($error->getMessage(), 'Unknown native module'), 'the bridge text stays out of the message');
    }
});

check('a platform failure is a RestoreCredentialError, retryable only when interrupted', static function () use ($methods): void {
    $reasons = [
        RestoreCredential::ERROR_E2EE_UNAVAILABLE => false,
        RestoreCredential::ERROR_INVALID_REQUEST => false,
        RestoreCredential::ERROR_INTERRUPTED => true,
        RestoreCredential::ERROR_CANCELLED => false,
        RestoreCredential::ERROR_UNEXPECTED => false,
    ];
    foreach ($reasons as $reason => $retryable) {
        $error = rejection(answered('save', ['status' => 3, 'error' => $reason], $methods['save']));
        same([RestoreCredentialError::class, $reason, $retryable], [$error::class, $error->reason, $error instanceof RestoreCredentialError && $error->isRetryable()], $reason);
        same("Restore credential call failed: {$reason}", $error->getMessage(), 'message');
    }
});

check('an answer outside the contract is invalidResponse', static function () use ($methods): void {
    $broken = [
        'save' => [['status' => 1], ['status' => 1, 'value' => ''], ['status' => 1, 'value' => 'not json'], ['status' => 1, 'value' => '[1]'], ['status' => 1, 'value' => 7]],
        'get' => [['status' => 1, 'value' => '"text"'], ['status' => 9], []],
        'clear' => [['status' => 3], ['status' => 2, 'error' => 'not an identifier'], ['status' => 3, 'error' => 5], ['status' => '1']],
    ];
    foreach ($broken as $method => $cases) {
        foreach ($cases as $values) {
            $error = rejection(answered($method, $values, $methods[$method]));
            $case = $method.' '.json_encode($values, JSON_THROW_ON_ERROR);
            same([RestoreCredentialError::class, RestoreCredential::ERROR_INVALID_RESPONSE], [$error::class, $error->reason], $case);
        }
    }
});

check('a bridge that throws reaches the caller', static function (): void {
    fake();
    throws(LogicException::class, static fn (): Thenable => RestoreCredential::clear());
});

check('an error reason is a short identifier', static function (): void {
    throws(InvalidArgumentException::class, static fn (): RestoreCredentialError => new RestoreCredentialError(''));
    throws(InvalidArgumentException::class, static fn (): RestoreCredentialError => new RestoreCredentialError('two words'));
    throws(InvalidArgumentException::class, static fn (): RestoreCredentialError => new RestoreCredentialError('Platform said: no'));
    throws(InvalidArgumentException::class, static fn (): RestoreCredentialUnsupported => new RestoreCredentialUnsupported(str_repeat('a', 65)));
});

check('PHP matches the wire contract in pam-native.idl.json', static function (): void {
    $idl = json_decode((string) file_get_contents(dirname(__DIR__).'/pam-native.idl.json'), true, flags: JSON_THROW_ON_ERROR);
    if (!is_array($idl) || !is_array($idl['enums'] ?? null) || !is_array($idl['records'] ?? null)) {
        throw new RuntimeException('pam-native.idl.json has no enums or records');
    }
    $cases = [];
    foreach (RestoreCredentialStatus::cases() as $case) {
        $cases[$case->name] = $case->value;
    }
    same($idl['enums']['RestoreCredentialStatus'] ?? null, $cases, 'RestoreCredentialStatus');
    $records = $idl['records'];
    same(['status', 'value', 'error'], array_keys(is_array($records['RestoreCredentialAnswer'] ?? null) ? $records['RestoreCredentialAnswer'] : []), 'RestoreCredentialAnswer fields');
    foreach (['SaveRequest' => 'save', 'GetRequest' => 'get'] as $record => $method) {
        $transport = fake();
        $transport->succeed(RestoreCredential::MODULE, $method, ['status' => 1, 'value' => '{}']);
        $method === 'save' ? RestoreCredential::save(registration()) : RestoreCredential::get(authentication());
        sameKeys(is_array($records[$record] ?? null) ? array_fill_keys(array_keys($records[$record]), true) : [], array_fill_keys(array_keys(sentPayload($transport)), true), $record);
    }
});

check('the plugin manifest is valid and names this provider', static function (): void {
    $root = dirname(__DIR__);
    $result = (new ManifestValidator())->validateFile($root.'/pam-native.plugin.json');
    if (!$result->passed()) {
        throw new RuntimeException('manifest: '.json_encode($result->diagnostics, JSON_THROW_ON_ERROR));
    }
    $manifest = json_decode((string) file_get_contents($root.'/pam-native.plugin.json'), true, flags: JSON_THROW_ON_ERROR);
    if (!is_array($manifest) || !is_array($manifest['php'] ?? null) || !is_array($manifest['modules'] ?? null)) {
        throw new RuntimeException('manifest has no php provider or modules');
    }
    $provider = $manifest['php']['provider'] ?? null;
    same(CredentialsPluginProvider::class, $provider, 'provider');
    same(true, is_string($provider) && is_a($provider, PluginProvider::class, true), 'the provider class loads and is a PluginProvider');
    $module = $manifest['modules'][0] ?? null;
    same(RestoreCredential::MODULE, is_array($module) ? ($module['name'] ?? null) : null, 'module name');
    same('CredentialsModule', is_array($module) ? ($module['iosClass'] ?? null) : null, 'iOS module (answers unsupported)');
    $ios = is_array($manifest['ios'] ?? null) ? $manifest['ios'] : [];
    same(false, isset($ios['frameworks']) || isset($ios['entitlements']), 'no iOS framework or entitlement for every app');
    // Sign in with Apple's entitlement only reaches apps that turn on plugins.credentials.appleSignIn.
    $options = is_array($manifest['options'] ?? null) ? $manifest['options'] : [];
    same('credentials', $options['configKey'] ?? null, 'option config key');
    $flag = is_array($options['flags'] ?? null) && is_array($options['flags']['appleSignIn'] ?? null) ? $options['flags']['appleSignIn'] : [];
    same(['description', 'ios'], array_keys($flag), 'the appleSignIn flag carries only an iOS fragment');
    $entitlements = is_array($flag['ios'] ?? null) && is_string($flag['ios']['entitlements'] ?? null) ? $flag['ios']['entitlements'] : '';
    $plist = simplexml_load_file($root.'/'.$entitlements);
    same(['com.apple.developer.applesignin'], $plist === false ? null : array_map('strval', $plist->xpath('/plist/dict/key') ?: []), 'entitlement keys');
    same(['Default'], $plist === false ? null : array_map('strval', $plist->xpath('/plist/dict/array/string') ?: []), 'entitlement value');
    $android = is_array($manifest['android'] ?? null) ? $manifest['android'] : [];
    same(false, isset($android['permissions']), 'no Android permission');
});

check('the reasons are the strings the native modules send', static function (): void {
    $swift = (string) file_get_contents(dirname(__DIR__).'/ios/Sources/CredentialsModule.swift');
    same(true, str_contains($swift, '"status": .integer('.RestoreCredentialStatus::Unsupported->value.'), "error": .text("'.RestoreCredential::ERROR_UNSUPPORTED.'")'), 'Swift unsupported answer');
    $kotlin = (string) file_get_contents(dirname(__DIR__).'/android/src/main/kotlin/dev/pam/credentials/RestoreCredentialAnswer.kt');
    $reasons = [
        RestoreCredential::ERROR_UNSUPPORTED,
        RestoreCredential::ERROR_E2EE_UNAVAILABLE,
        RestoreCredential::ERROR_INVALID_REQUEST,
        RestoreCredential::ERROR_INTERRUPTED,
        RestoreCredential::ERROR_CANCELLED,
        RestoreCredential::ERROR_UNEXPECTED,
    ];
    foreach ($reasons as $reason) {
        same(true, str_contains($kotlin, '"'.$reason.'"'), "Kotlin {$reason}");
    }
    $apple = [
        Credentials::ERROR_CANCELLED,
        Credentials::ERROR_NOT_INTERACTIVE,
        Credentials::ERROR_BUSY,
        Credentials::ERROR_FAILED,
        Credentials::ERROR_UNEXPECTED,
    ];
    foreach ($apple as $reason) {
        same(true, str_contains($swift, '"'.$reason.'"'), "Swift {$reason}");
    }
});

/** The rejection of a settled Sign in with Apple call. */
function appleRejection(Thenable $promise): AppleSignInException
{
    $reason = null;
    $promise->then(
        static function (mixed $value): never {
            throw new RuntimeException('the call fulfilled with '.var_export($value, true));
        },
        static function (Throwable $error) use (&$reason): void {
            $reason = $error;
        },
    );
    if (!$reason instanceof AppleSignInException) {
        throw new RuntimeException('the call did not reject with an AppleSignInException (state '.$promise->state()->name.')');
    }

    return $reason;
}

const APPLE_NONCE = '2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae';
const APPLE_TOKEN = 'eyJraWQiOiJXNldjT0tCIiwiYWxnIjoiUlMyNTYifQ.eyJpc3MiOiJodHRwczovL2FwcGxlaWQuYXBwbGUuY29tIn0.c2ln';
const APPLE_USER = '001234.0f1e2d3c4b5a69788796a5b4c3d2e1f0.1234';

/**
 * @param array<string, string|int> $override
 * @return array<string, string|int>
 */
function appleAnswer(array $override = []): array
{
    return array_replace([
        'status' => 1,
        'user' => APPLE_USER,
        'identityToken' => APPLE_TOKEN,
        'authorizationCode' => 'c1a2b3.0.abcd.EfGh',
        'email' => 'x7k2@privaterelay.appleid.com',
        'givenName' => 'Ana',
        'familyName' => 'Souza',
        'realUserStatus' => 3,
    ], $override);
}

$appleMethods = [
    'appleSignIn' => static fn (): Thenable => Credentials::signInWithApple(APPLE_NONCE),
    'appleCredentialState' => static fn (): Thenable => Credentials::appleCredentialState(APPLE_USER),
];

check('signInWithApple sends the nonce and both scopes by default and maps every field', static function (): void {
    $transport = fake();
    $transport->succeed(RestoreCredential::MODULE, 'appleSignIn', appleAnswer());
    $credential = fulfilled(Credentials::signInWithApple(APPLE_NONCE));
    sameKeys(['nonce' => APPLE_NONCE, 'email' => true, 'fullName' => true], sentPayload($transport), 'payload');
    if (!$credential instanceof AppleCredential) {
        throw new RuntimeException('not an AppleCredential');
    }
    same(
        [APPLE_USER, APPLE_TOKEN, 'c1a2b3.0.abcd.EfGh', 'x7k2@privaterelay.appleid.com', 'Ana', 'Souza', AppleRealUserStatus::LikelyReal],
        [$credential->user, $credential->identityToken, $credential->authorizationCode, $credential->email, $credential->givenName, $credential->familyName, $credential->realUserStatus],
        'credential',
    );
    $transport->assertSatisfied();
});

check('later sign-ins carry no email or name, and the scopes asked for are the ones sent', static function (): void {
    $transport = fake();
    $later = appleAnswer(['realUserStatus' => 1]);
    unset($later['email'], $later['givenName'], $later['familyName']);
    $transport->succeed(RestoreCredential::MODULE, 'appleSignIn', $later);
    $credential = fulfilled(Credentials::signInWithApple(APPLE_NONCE, []));
    sameKeys(['nonce' => APPLE_NONCE, 'email' => false, 'fullName' => false], sentPayload($transport), 'payload without scopes');
    same([null, null, null, AppleRealUserStatus::Unsupported], $credential instanceof AppleCredential
        ? [$credential->email, $credential->givenName, $credential->familyName, $credential->realUserStatus] : [], 'later sign-in');

    $transport->succeed(RestoreCredential::MODULE, 'appleSignIn', appleAnswer());
    fulfilled(Credentials::signInWithApple(APPLE_NONCE, [Credentials::SCOPE_FULL_NAME]));
    sameKeys(['nonce' => APPLE_NONCE, 'email' => false, 'fullName' => true], sentPayload($transport), 'payload with the name only');
    $transport->assertSatisfied();
});

check('the identity token and the authorization code stay out of stack traces', static function (): void {
    $parameters = (new ReflectionMethod(AppleCredential::class, '__construct'))->getParameters();
    $sensitive = [];
    foreach ($parameters as $parameter) {
        if ($parameter->getAttributes(SensitiveParameter::class) !== []) {
            $sensitive[] = $parameter->getName();
        }
    }
    same(['identityToken', 'authorizationCode'], $sensitive, 'sensitive parameters');
});

check('appleCredentialState sends the user and fulfills with each of the four states', static function (): void {
    foreach ([1 => AppleCredentialState::Authorized, 2 => AppleCredentialState::Revoked, 3 => AppleCredentialState::NotFound, 4 => AppleCredentialState::Transferred] as $wire => $state) {
        $transport = fake();
        $transport->succeed(RestoreCredential::MODULE, 'appleCredentialState', ['status' => 1, 'value' => $wire]);
        same($state, fulfilled(Credentials::appleCredentialState(APPLE_USER)), $state->name);
        same(['user' => APPLE_USER], sentPayload($transport), 'payload');
    }
});

check('Sign in with Apple arguments that cannot be right are refused before any native call', static function (): void {
    $transport = fake();
    $bad = [
        'empty nonce' => static fn (): Thenable => Credentials::signInWithApple(''),
        'short nonce' => static fn (): Thenable => Credentials::signInWithApple(str_repeat('a', 15)),
        'long nonce' => static fn (): Thenable => Credentials::signInWithApple(str_repeat('a', 513)),
        'nonce with a space' => static fn (): Thenable => Credentials::signInWithApple(str_repeat('a', 16).' b'),
        'nonce with a newline' => static fn (): Thenable => Credentials::signInWithApple(str_repeat('a', 16)."\n"),
        'non-ASCII nonce' => static fn (): Thenable => Credentials::signInWithApple(str_repeat('á', 16)),
        'unknown scope' => static fn (): Thenable => Credentials::signInWithApple(APPLE_NONCE, ['phone']),
        'repeated scope' => static fn (): Thenable => Credentials::signInWithApple(APPLE_NONCE, ['email', 'email']),
        'empty user' => static fn (): Thenable => Credentials::appleCredentialState(''),
        'user with a space' => static fn (): Thenable => Credentials::appleCredentialState('001234 abc'),
        'long user' => static fn (): Thenable => Credentials::appleCredentialState(str_repeat('1', 257)),
    ];
    foreach ($bad as $case => $call) {
        try {
            throws(InvalidArgumentException::class, $call);
        } catch (RuntimeException $error) {
            throw new RuntimeException("{$case}: {$error->getMessage()}");
        }
    }
    same([], $transport->calls(), 'native calls');
    $transport->succeed(RestoreCredential::MODULE, 'appleSignIn', appleAnswer());
    fulfilled(Credentials::signInWithApple(str_repeat('~', 16)));
    $transport->succeed(RestoreCredential::MODULE, 'appleSignIn', appleAnswer());
    fulfilled(Credentials::signInWithApple(str_repeat('a', 512)));
    $transport->succeed(RestoreCredential::MODULE, 'appleCredentialState', ['status' => 1, 'value' => 1]);
    fulfilled(Credentials::appleCredentialState(str_repeat('1', 256)));
});

check('Android, hosts without the plugin and apps without the option reject with AppleSignInUnsupported', static function () use ($appleMethods): void {
    foreach ($appleMethods as $method => $call) {
        // Android's module and iOS without plugins.credentials.appleSignIn answer unsupported.
        $error = appleRejection(answered($method, ['status' => 2, 'error' => Credentials::ERROR_UNSUPPORTED], $call));
        same([AppleSignInUnsupported::class, Credentials::ERROR_UNSUPPORTED], [$error::class, $error->reason], $method);
        // A host without the module at all.
        $transport = fake();
        $transport->fail(RestoreCredential::MODULE, $method, 'Unknown credentials method '.$method);
        $error = appleRejection($call());
        same([AppleSignInUnsupported::class, Credentials::ERROR_UNSUPPORTED], [$error::class, $error->reason], $method.' without the module');
        same(false, str_contains($error->getMessage(), 'Unknown'), 'the bridge text stays out of the message');
    }
});

check('a cancelled or failed sheet is an AppleSignInError with its reason', static function () use ($appleMethods): void {
    foreach ([Credentials::ERROR_CANCELLED, Credentials::ERROR_NOT_INTERACTIVE, Credentials::ERROR_BUSY, Credentials::ERROR_FAILED, Credentials::ERROR_UNEXPECTED] as $reason) {
        $error = appleRejection(answered('appleSignIn', ['status' => 3, 'error' => $reason], $appleMethods['appleSignIn']));
        same([AppleSignInError::class, $reason, "Sign in with Apple failed: {$reason}"], [$error::class, $error->reason, $error->getMessage()], $reason);
    }
    $error = appleRejection(answered('appleCredentialState', ['status' => 3, 'error' => Credentials::ERROR_UNEXPECTED], $appleMethods['appleCredentialState']));
    same([AppleSignInError::class, Credentials::ERROR_UNEXPECTED], [$error::class, $error->reason], 'credential state failure');
});

check('a Sign in with Apple answer outside the contract is invalidResponse', static function () use ($appleMethods): void {
    $missing = static function (string $field): array {
        $answer = appleAnswer();
        unset($answer[$field]);

        return $answer;
    };
    $broken = [
        'appleSignIn' => [
            $missing('user'), $missing('identityToken'), $missing('authorizationCode'), $missing('realUserStatus'),
            appleAnswer(['user' => '']), appleAnswer(['identityToken' => 'not-a-jwt']), appleAnswer(['email' => '']),
            appleAnswer(['givenName' => 7]), appleAnswer(['realUserStatus' => 0]), appleAnswer(['realUserStatus' => '3']),
            ['status' => 9], ['status' => 3], ['status' => 2, 'error' => 'two words'],
        ],
        'appleCredentialState' => [['status' => 1], ['status' => 1, 'value' => 0], ['status' => 1, 'value' => 5], ['status' => 1, 'value' => 'authorized']],
    ];
    foreach ($broken as $method => $cases) {
        foreach ($cases as $values) {
            $error = appleRejection(answered($method, $values, $appleMethods[$method]));
            $case = $method.' '.json_encode($values, JSON_THROW_ON_ERROR);
            same([AppleSignInError::class, Credentials::ERROR_INVALID_RESPONSE], [$error::class, $error->reason], $case);
        }
    }
});

check('a Sign in with Apple error reason is a short identifier', static function (): void {
    throws(InvalidArgumentException::class, static fn (): AppleSignInError => new AppleSignInError(''));
    throws(InvalidArgumentException::class, static fn (): AppleSignInError => new AppleSignInError('The operation couldn’t be completed.'));
    throws(InvalidArgumentException::class, static fn (): AppleSignInUnsupported => new AppleSignInUnsupported(str_repeat('a', 65)));
});

check('Sign in with Apple matches the wire contract in pam-native.idl.json', static function (): void {
    $idl = json_decode((string) file_get_contents(dirname(__DIR__).'/pam-native.idl.json'), true, flags: JSON_THROW_ON_ERROR);
    if (!is_array($idl) || !is_array($idl['enums'] ?? null) || !is_array($idl['records'] ?? null)) {
        throw new RuntimeException('pam-native.idl.json has no enums or records');
    }
    foreach ([AppleCredentialState::class, AppleRealUserStatus::class] as $enum) {
        $cases = [];
        foreach ($enum::cases() as $case) {
            $cases[$case->name] = $case->value;
        }
        $name = substr($enum, strrpos($enum, '\\') + 1);
        same($idl['enums'][$name] ?? null, $cases, $name);
    }
    $records = $idl['records'];
    $fields = static fn (string $record): array => is_array($records[$record] ?? null) ? array_keys($records[$record]) : [];
    $transport = fake();
    $transport->succeed(RestoreCredential::MODULE, 'appleSignIn', appleAnswer());
    Credentials::signInWithApple(APPLE_NONCE);
    sameKeys(array_fill_keys($fields('AppleSignInRequest'), true), array_fill_keys(array_keys(sentPayload($transport)), true), 'AppleSignInRequest');
    $transport->succeed(RestoreCredential::MODULE, 'appleCredentialState', ['status' => 1, 'value' => 1]);
    Credentials::appleCredentialState(APPLE_USER);
    same($fields('AppleCredentialStateRequest'), array_keys(sentPayload($transport)), 'AppleCredentialStateRequest');
    sameKeys(array_fill_keys($fields('AppleSignInAnswer'), true), array_fill_keys([...array_keys(appleAnswer()), 'error'], true), 'AppleSignInAnswer');
    same(['status', 'value', 'error'], $fields('AppleCredentialStateAnswer'), 'AppleCredentialStateAnswer');
});

require_once dirname(__DIR__).'/examples/server/AppleSignInServer.php';

/**
 * A local stand-in for https://appleid.apple.com/auth/keys: an RSA key, its
 * JWKS and a signer of identity tokens with Apple's claims.
 *
 * @return array{keys: array<string, Firebase\JWT\Key>, sign: Closure(array<string, mixed>, ?string=): string}
 */
function appleKeySet(): array
{
    $private = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    $details = $private === false ? false : openssl_pkey_get_details($private);
    $rsa = $details === false ? null : ($details['rsa'] ?? null);
    if ($private === false || !is_array($rsa) || !is_string($rsa['n'] ?? null) || !is_string($rsa['e'] ?? null)) {
        throw new RuntimeException('cannot make an RSA key');
    }
    $jwks = ['keys' => [[
        'kty' => 'RSA', 'kid' => 'test-kid', 'use' => 'sig', 'alg' => 'RS256',
        'n' => b64url($rsa['n']), 'e' => b64url($rsa['e']),
    ]]];

    return [
        'keys' => Firebase\JWT\JWK::parseKeySet($jwks),
        'sign' => static function (array $claims, ?string $kid = 'test-kid') use ($private): string {
            return Firebase\JWT\JWT::encode($claims, $private, 'RS256', $kid);
        },
    ];
}

/**
 * @param array<string, mixed> $override
 * @return array<string, mixed>
 */
function appleClaims(string $nonce, array $override = []): array
{
    $now = time();

    return array_replace([
        'iss' => AppleIdentityToken::ISSUER,
        'aud' => 'com.example.app',
        'exp' => $now + 600,
        'iat' => $now,
        'sub' => APPLE_USER,
        'nonce' => hash('sha256', $nonce),
        'nonce_supported' => true,
        'email' => 'x7k2@privaterelay.appleid.com',
    ], $override);
}

check('server recipe: a valid identity token verifies, and wrong iss, aud, nonce, exp or key does not', static function (): void {
    ['keys' => $keys, 'sign' => $sign] = appleKeySet();
    $verifier = new AppleIdentityToken($keys, 'com.example.app');
    $nonce = bin2hex(random_bytes(32));
    same(APPLE_USER, $verifier->verify($sign(appleClaims($nonce)), $nonce), 'valid token');

    $other = appleKeySet();
    $refused = [
        'issuer' => $sign(appleClaims($nonce, ['iss' => 'https://appleid.example.com'])),
        'audience' => $sign(appleClaims($nonce, ['aud' => 'com.example.other'])),
        'audience list' => $sign(appleClaims($nonce, ['aud' => ['com.example.app']])),
        'nonce of another sign-in' => $sign(appleClaims(bin2hex(random_bytes(32)))),
        'raw nonce in the token' => $sign(appleClaims($nonce, ['nonce' => $nonce])),
        'no nonce' => $sign(array_diff_key(appleClaims($nonce), ['nonce' => true])),
        'expired' => $sign(appleClaims($nonce, ['exp' => time() - 120, 'iat' => time() - 720])),
        'not yet valid' => $sign(appleClaims($nonce, ['nbf' => time() + 600])),
        'no subject' => $sign(appleClaims($nonce, ['sub' => ''])),
        'signed by another key' => ($other['sign'])(appleClaims($nonce)),
        'unknown kid' => $sign(appleClaims($nonce), 'other-kid'),
        'tampered payload' => (static function () use ($sign, $nonce): string {
            [$header, , $signature] = explode('.', $sign(appleClaims($nonce)));

            return $header.'.'.b64url((string) json_encode(appleClaims($nonce, ['sub' => 'attacker']))).'.'.$signature;
        })(),
        'alg none' => b64url('{"alg":"none","kid":"test-kid"}').'.'.b64url((string) json_encode(appleClaims($nonce))).'.',
        'HS256 with the public key' => Firebase\JWT\JWT::encode(appleClaims($nonce), 'test-kid-secret-that-is-long-enough-for-hs256', 'HS256', 'test-kid'),
        'empty' => '',
        'too long' => str_repeat('a', 8_193),
    ];
    foreach ($refused as $case => $token) {
        same(null, $verifier->verify($token, $nonce), $case);
    }
    same(null, $verifier->verify($sign(appleClaims($nonce)), ''), 'empty nonce');
});

check('server recipe: a nonce is consumed once, and an expired or unknown one never', static function (): void {
    $database = new PDO('sqlite::memory:', options: [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    $database->exec('CREATE TABLE apple_sign_in_nonces (nonce_hash CHAR(64) PRIMARY KEY, expires_at BIGINT NOT NULL)');
    $nonces = new AppleSignInNonces($database);
    $nonce = $nonces->issue();
    same(1, preg_match('/^[0-9a-f]{64}$/D', $nonce), 'nonce shape');
    same(false, $nonce === $nonces->issue(), 'nonces differ');
    $query = $database->query('SELECT nonce_hash FROM apple_sign_in_nonces');
    $stored = $query === false ? [] : $query->fetchAll(PDO::FETCH_COLUMN);
    same(false, in_array($nonce, $stored, true), 'only the hash is stored');
    same(true, $nonces->consume($nonce), 'first use');
    same(false, $nonces->consume($nonce), 'second use');
    same(false, $nonces->consume(bin2hex(random_bytes(32))), 'never issued');
    same(false, $nonces->consume('not hex'), 'not a nonce');
    $expired = (new AppleSignInNonces($database, ttlSeconds: -1))->issue();
    same(false, $nonces->consume($expired), 'expired');
});

check('server recipe: issuing a nonce deletes the expired ones that were never used', static function (): void {
    $database = new PDO('sqlite::memory:', options: [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    $database->exec('CREATE TABLE apple_sign_in_nonces (nonce_hash CHAR(64) PRIMARY KEY, expires_at BIGINT NOT NULL)');
    $count = static function () use ($database): int {
        $query = $database->query('SELECT COUNT(*) FROM apple_sign_in_nonces');

        return $query === false ? -1 : (int) $query->fetchColumn();
    };
    $abandoned = new AppleSignInNonces($database, ttlSeconds: -1);
    for ($i = 0; $i < 5; $i++) {
        $abandoned->issue();
    }
    same(1, $count(), 'each issue deletes the expired rows before it inserts');
    $nonces = new AppleSignInNonces($database);
    $live = $nonces->issue();
    $other = $nonces->issue();
    same(2, $count(), 'unexpired nonces stay');
    same(true, $nonces->consume($live), 'an unexpired nonce still works after a cleanup');
    same(true, $nonces->consume($other), 'and so does the other one');
});

check('src runs on the PAM mobile PHP runtime (MobileRuntimeAudit)', static function (): void {
    same([], (new MobileRuntimeAudit())->auditDirectory(dirname(__DIR__).'/src'), 'findings');
});

NativeModules::useTransport(null);
fwrite(STDOUT, Tally::$passed.' passed, '.Tally::$failed." failed\n");
exit(Tally::$failed === 0 ? 0 : 1);
