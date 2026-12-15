<?php

declare(strict_types=1);

namespace Pam\Credentials;

use InvalidArgumentException;
use SensitiveParameter;

/**
 * What Sign in with Apple returned. Only the identity token proves who the
 * user is, and only after your server verified it: never trust $user, $email
 * or the name on their own.
 */
final readonly class AppleCredential
{
    /**
     * @param string $user stable identifier of the user for this app's team
     * @param string $identityToken JWT signed by Apple (RS256): verify its
     *                              signature against https://appleid.apple.com/auth/keys,
     *                              `iss`, `aud` (your bundle id), `exp` and `nonce`
     * @param string $authorizationCode single-use code, valid for five minutes, that
     *                                  your server can exchange with Apple for tokens
     * @param string|null $email real or private relay email; first sign-in only
     * @param string|null $givenName first sign-in only
     * @param string|null $familyName first sign-in only
     */
    public function __construct(
        public string $user,
        #[SensitiveParameter] public string $identityToken,
        #[SensitiveParameter] public string $authorizationCode,
        public ?string $email,
        public ?string $givenName,
        public ?string $familyName,
        public AppleRealUserStatus $realUserStatus,
    ) {
    }

    /**
     * @param array<string, mixed> $values the native answer
     * @throws InvalidArgumentException when the answer is outside the wire contract
     */
    public static function fromAnswer(array $values): self
    {
        $text = static function (string $name, bool $required) use ($values): ?string {
            $value = $values[$name] ?? null;
            if ($value === null && !$required) {
                return null;
            }
            if (!is_string($value) || $value === '') {
                throw new InvalidArgumentException("The answer's {$name} is not a non-empty string.");
            }

            return $value;
        };
        $status = $values['realUserStatus'] ?? null;
        $status = is_int($status) ? AppleRealUserStatus::tryFrom($status) : null;
        if ($status === null) {
            throw new InvalidArgumentException('Unknown real user status.');
        }
        $token = (string) $text('identityToken', true);
        if (substr_count($token, '.') !== 2) {
            throw new InvalidArgumentException('The identity token is not a JWT.');
        }

        return new self(
            (string) $text('user', true),
            $token,
            (string) $text('authorizationCode', true),
            $text('email', false),
            $text('givenName', false),
            $text('familyName', false),
            $status,
        );
    }
}
