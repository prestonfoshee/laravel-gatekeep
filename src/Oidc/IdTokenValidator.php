<?php

declare(strict_types=1);

namespace Gatekeep\Oidc;

use Gatekeep\Exceptions\AudienceMismatch;
use Gatekeep\Exceptions\ExpiredAssertion;
use Gatekeep\Exceptions\InvalidSignature;
use Gatekeep\Exceptions\IssuerMismatch;
use Gatekeep\Exceptions\NonceMismatch;
use Jose\Component\Core\Algorithm;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWK;
use Jose\Component\Core\JWKSet;
use Jose\Component\Signature\Algorithm\ES256;
use Jose\Component\Signature\Algorithm\ES384;
use Jose\Component\Signature\Algorithm\ES512;
use Jose\Component\Signature\Algorithm\PS256;
use Jose\Component\Signature\Algorithm\PS384;
use Jose\Component\Signature\Algorithm\PS512;
use Jose\Component\Signature\Algorithm\RS256;
use Jose\Component\Signature\Algorithm\RS384;
use Jose\Component\Signature\Algorithm\RS512;
use Jose\Component\Signature\JWSVerifier;
use Jose\Component\Signature\Serializer\CompactSerializer;
use JsonException;
use SensitiveParameter;
use Throwable;

/**
 * Validates a compact ID token with a cached JWKS.
 *
 * Allowed algorithms are the public-key signatures. `none` and `HS*` are rejected
 * before a key is selected, so a symmetric key cannot verify the token.
 */
final class IdTokenValidator
{
    /**
     * @var list<string>
     */
    private const ALLOWED = [
        'RS256',
        'RS384',
        'RS512',
        'ES256',
        'ES384',
        'ES512',
        'PS256',
        'PS384',
        'PS512',
    ];

    private readonly AlgorithmManager $algorithms;

    private readonly JWSVerifier $verifier;

    private readonly CompactSerializer $serializer;

    public function __construct(private readonly JwksCache $jwks)
    {
        $this->algorithms = new AlgorithmManager([
            new RS256,
            new RS384,
            new RS512,
            new ES256,
            new ES384,
            new ES512,
            new PS256,
            new PS384,
            new PS512,
        ]);
        $this->verifier = new JWSVerifier($this->algorithms);
        $this->serializer = new CompactSerializer;
    }

    /**
     * @return array<string, mixed>
     */
    public function validate(
        #[SensitiveParameter] string $token,
        string $jwksUri,
        string $issuer,
        string $audience,
        string $nonce,
    ): array {
        if (strlen($token) > 16384) {
            throw new InvalidSignature;
        }

        $header = $this->header($token);
        $algorithm = $this->algorithm($header);
        $kid = $this->keyId($header);
        $key = $this->select($this->jwks->get($jwksUri), $algorithm, $kid);

        if (! $key instanceof JWK) {
            $key = $this->select($this->jwks->refresh($jwksUri), $algorithm, $kid);
        }

        if (! $key instanceof JWK) {
            throw new InvalidSignature;
        }

        $claims = $this->claims($token, $key);
        $this->assertClaims($claims, $issuer, $audience, $nonce);

        return $claims;
    }

    /**
     * @return array<string, mixed>
     */
    private function header(string $token): array
    {
        $parts = explode('.', $token, 4);

        if (count($parts) !== 3 || $parts[0] === '' || $parts[1] === '') {
            throw new InvalidSignature;
        }

        try {
            $decoded = json_decode($this->base64Url($parts[0]), true, 16, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw new InvalidSignature;
        }

        if (! is_array($decoded) || array_is_list($decoded)) {
            throw new InvalidSignature;
        }

        if (array_key_exists('crit', $decoded) || (array_key_exists('b64', $decoded) && $decoded['b64'] !== true)) {
            throw new InvalidSignature;
        }

        $header = [];

        foreach ($decoded as $name => $value) {
            if (! is_string($name)) {
                throw new InvalidSignature;
            }

            $header[$name] = $value;
        }

        return $header;
    }

    /**
     * @param  array<string, mixed>  $header
     */
    private function algorithm(array $header): string
    {
        $algorithm = $header['alg'] ?? null;

        if (! is_string($algorithm) || ! in_array($algorithm, self::ALLOWED, true)) {
            throw new InvalidSignature;
        }

        return $algorithm;
    }

    /**
     * @param  array<string, mixed>  $header
     */
    private function keyId(array $header): ?string
    {
        if (! array_key_exists('kid', $header)) {
            return null;
        }

        $kid = $header['kid'];

        if (! is_string($kid) || $kid === '') {
            throw new InvalidSignature;
        }

        return $kid;
    }

    /**
     * @param  list<array<string, mixed>>  $keys
     */
    private function select(array $keys, string $algorithm, ?string $kid): ?JWK
    {
        if ($keys === []) {
            return null;
        }

        $parsed = [];

        foreach ($keys as $values) {
            if (! $this->isPublicAsymmetricKey($values)) {
                continue;
            }

            try {
                $parsed[] = new JWK($values);
            } catch (Throwable) {
                continue;
            }
        }

        if ($parsed === []) {
            return null;
        }

        $implementation = $this->implementation($algorithm);

        try {
            if ($kid !== null) {
                return (new JWKSet($parsed))->selectKey('sig', $implementation, ['kid' => $kid]);
            }

            if (count($keys) !== 1) {
                return null;
            }

            return (new JWKSet($parsed))->selectKey('sig', $implementation);
        } catch (Throwable) {
            return null;
        }
    }

    /**
     * @param  array<string, mixed>  $values
     */
    private function isPublicAsymmetricKey(array $values): bool
    {
        $type = $values['kty'] ?? null;

        if (! is_string($type) || $type === '' || $type === 'oct') {
            return false;
        }

        foreach (['d', 'p', 'q', 'dp', 'dq', 'qi', 'k'] as $secret) {
            if (array_key_exists($secret, $values)) {
                return false;
            }
        }

        return true;
    }

    /**
     * @return array<string, mixed>
     */
    private function claims(#[SensitiveParameter] string $token, JWK $key): array
    {
        try {
            $jws = $this->serializer->unserialize($token);
            $verified = $this->verifier->verifyWithKey($jws, $key, 0);
        } catch (Throwable) {
            throw new InvalidSignature;
        }

        if ($verified !== true) {
            throw new InvalidSignature;
        }

        $payload = $jws->getPayload();

        if (! is_string($payload) || $payload === '') {
            throw new InvalidSignature;
        }

        try {
            $decoded = json_decode($payload, true, 32, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw new InvalidSignature;
        }

        if (! is_array($decoded) || array_is_list($decoded)) {
            throw new InvalidSignature;
        }

        $claims = [];

        foreach ($decoded as $name => $value) {
            if (! is_string($name)) {
                throw new InvalidSignature;
            }

            $claims[$name] = $value;
        }

        return $claims;
    }

    /**
     * @param  array<string, mixed>  $claims
     */
    private function assertClaims(array $claims, string $issuer, string $audience, string $nonce): void
    {
        $issuedBy = $claims['iss'] ?? null;

        if (! is_string($issuedBy) || ! hash_equals($issuer, $issuedBy)) {
            throw new IssuerMismatch;
        }

        $this->assertAudience($claims, $audience);
        $this->assertTimes($claims);
        $presented = $claims['nonce'] ?? null;

        if (! is_string($presented) || ! hash_equals($nonce, $presented)) {
            throw new NonceMismatch;
        }

        $subject = $claims['sub'] ?? null;

        if (! is_string($subject) || $subject === '') {
            throw new InvalidSignature;
        }
    }

    /**
     * @param  array<string, mixed>  $claims
     */
    private function assertAudience(array $claims, string $audience): void
    {
        $presented = $claims['aud'] ?? null;
        $audiences = [];

        if (is_string($presented) && $presented !== '') {
            $audiences = [$presented];
        } elseif (is_array($presented)) {
            foreach ($presented as $value) {
                if (is_string($value) && $value !== '') {
                    $audiences[] = $value;
                }
            }
        }

        if (! in_array($audience, $audiences, true)) {
            throw new AudienceMismatch;
        }

        if (count($audiences) < 2) {
            return;
        }

        $authorized = $claims['azp'] ?? null;

        if (! is_string($authorized) || ! hash_equals($audience, $authorized)) {
            throw new AudienceMismatch;
        }
    }

    /**
     * @param  array<string, mixed>  $claims
     */
    private function assertTimes(array $claims): void
    {
        $now = time();
        $skew = $this->clockSkew();
        $expires = $claims['exp'] ?? null;
        $notBefore = $claims['nbf'] ?? null;

        if (! is_int($expires)) {
            throw new ExpiredAssertion('The ID token has expired.');
        }

        if ($notBefore !== null && ! is_int($notBefore)) {
            throw new ExpiredAssertion('The ID token is not valid yet.');
        }

        if (is_int($notBefore) && $notBefore > $now + $skew) {
            throw new ExpiredAssertion('The ID token is not valid yet.');
        }

        if ($expires + $skew <= $now) {
            throw new ExpiredAssertion('The ID token has expired.');
        }
    }

    private function implementation(string $algorithm): Algorithm
    {
        return match ($algorithm) {
            'RS256' => new RS256,
            'RS384' => new RS384,
            'RS512' => new RS512,
            'ES256' => new ES256,
            'ES384' => new ES384,
            'ES512' => new ES512,
            'PS256' => new PS256,
            'PS384' => new PS384,
            'PS512' => new PS512,
            default => throw new InvalidSignature,
        };
    }

    private function clockSkew(): int
    {
        $value = config('gatekeep.oidc.clock_skew_seconds', 120);
        $seconds = is_numeric($value) ? (int) $value : 120;

        return max(0, $seconds);
    }

    private function base64Url(string $value): string
    {
        $remainder = strlen($value) % 4;

        if ($remainder !== 0) {
            $value .= str_repeat('=', 4 - $remainder);
        }

        $decoded = base64_decode(strtr($value, '-_', '+/'), true);

        if ($decoded === false) {
            throw new InvalidSignature;
        }

        return $decoded;
    }
}
