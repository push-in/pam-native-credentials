<?php

declare(strict_types=1);

require dirname(__DIR__).'/vendor/autoload.php';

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
    same(false, isset($ios['frameworks']) || isset($ios['entitlements']), 'no iOS framework or entitlement');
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
});

check('src runs on the PAM mobile PHP runtime (MobileRuntimeAudit)', static function (): void {
    same([], (new MobileRuntimeAudit())->auditDirectory(dirname(__DIR__).'/src'), 'findings');
});

NativeModules::useTransport(null);
fwrite(STDOUT, Tally::$passed.' passed, '.Tally::$failed." failed\n");
exit(Tally::$failed === 0 ? 0 : 1);
