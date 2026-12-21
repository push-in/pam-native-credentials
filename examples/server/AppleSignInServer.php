<?php

declare(strict_types=1);

// Server side of Sign in with Apple, for your backend (not the app):
// firebase/php-jwt 7 for the token, PDO for single-use nonces. Copy it into
// your project; tests/run.php runs it against a local key set.

use Firebase\JWT\JWT;
use Firebase\JWT\Key;

/**
 * Nonces your server issues for one sign-in each. The app passes
 * hash('sha256', $nonce) to Credentials::signInWithApple() and sends the
 * identity token back with $nonce: a token someone copied is useless without
 * the nonce, and the nonce works once.
 *
 *     CREATE TABLE apple_sign_in_nonces (nonce_hash CHAR(64) PRIMARY KEY, expires_at BIGINT NOT NULL);
 */
final readonly class AppleSignInNonces
{
    public function __construct(private PDO $database, private int $ttlSeconds = 600)
    {
    }

    /**
     * A new nonce for the app; store nothing else with it. The endpoint that
     * calls this is anonymous (it runs before sign-in), so it first deletes
     * the expired nonces: unused ones would otherwise stay in the table
     * forever. Rate limit that endpoint per client too.
     */
    public function issue(): string
    {
        $now = time();
        $this->database->prepare('DELETE FROM apple_sign_in_nonces WHERE expires_at <= ?')->execute([$now]);
        $nonce = bin2hex(random_bytes(32));
        $this->database->prepare('INSERT INTO apple_sign_in_nonces (nonce_hash, expires_at) VALUES (?, ?)')
            ->execute([hash('sha256', $nonce), $now + $this->ttlSeconds]);

        return $nonce;
    }

    /** True once per issued, unexpired nonce: the DELETE is atomic, so two requests cannot both use it. */
    public function consume(string $nonce): bool
    {
        if (preg_match('/^[0-9a-f]{64}$/D', $nonce) !== 1) {
            return false;
        }
        $delete = $this->database->prepare('DELETE FROM apple_sign_in_nonces WHERE nonce_hash = ? AND expires_at > ?');
        $delete->execute([hash('sha256', $nonce), time()]);

        return $delete->rowCount() === 1;
    }
}

/** Verifies the identity token of Sign in with Apple. */
final readonly class AppleIdentityToken
{
    public const string ISSUER = 'https://appleid.apple.com';

    /** Apple's signing keys (JWKS). */
    public const string KEYS_URL = 'https://appleid.apple.com/auth/keys';

    /**
     * @param array<string, Key>|ArrayAccess<string, Key> $keys Apple's keys by `kid`:
     *                                                          a Firebase\JWT\CachedKeySet over KEYS_URL
     * @param string $bundleId the app's bundle identifier, the token's audience
     */
    public function __construct(private array|ArrayAccess $keys, private string $bundleId)
    {
    }

    /**
     * @param string $nonce the nonce the app sent back, already consumed by AppleSignInNonces
     * @return string|null Apple's user identifier (`sub`), or null when the token does not verify
     */
    public function verify(string $identityToken, string $nonce): ?string
    {
        if ($identityToken === '' || strlen($identityToken) > 8_192 || $nonce === '') {
            return null;
        }
        try {
            // Signature with the key of the token's `kid` and its algorithm (RS256), `exp`, `nbf` and `iat`.
            $claims = get_object_vars(JWT::decode($identityToken, $this->keys));
        } catch (UnexpectedValueException | DomainException | InvalidArgumentException) {
            return null;
        }
        $audience = $claims['aud'] ?? null;
        $tokenNonce = $claims['nonce'] ?? null;
        $user = $claims['sub'] ?? null;
        if (($claims['iss'] ?? null) !== self::ISSUER
            || !is_string($audience) || !hash_equals($this->bundleId, $audience)
            || !is_string($tokenNonce) || !hash_equals(hash('sha256', $nonce), $tokenNonce)
            || !is_string($user) || $user === ''
        ) {
            return null;
        }

        return $user;
    }
}
