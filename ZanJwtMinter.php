<?php

declare(strict_types=1);

namespace ZanHosting\ZanJwt;

use JsonException;
use ZanHosting\ZanCrypto\_enum\Algo;
use ZanHosting\ZanCrypto\_enum\AlgoPair;
use ZanHosting\ZanCrypto\JoseEcdsa;
use ZanHosting\ZanCrypto\OpenSslUtils;
use ZanHosting\ZanCrypto\SodiumUtils;
use ZanHosting\ZanJwt\_dto\SigningKey;
use ZanHosting\ZanJwt\_enum\JwtClaim;
use ZanHosting\ZanJwt\_interface\StatementSigner;
use ZanHosting\ZanUtils\ZanUtils;
use function json_encode;
use function time;
use const JSON_THROW_ON_ERROR;

/**
 * Creates signed JWTs (RFC 7519) using either an in-memory private key or an
 * external StatementSigner. Stateless—key loading and storage are the caller's
 * responsibility. Use ZanJwt to verify tokens.
 */
final class ZanJwtMinter
{
    /**
     * Mints a token with the given claims signed by a local key. Sets `iat`
     * to now, `exp` to `$lifetimeSeconds` from now, and `jti` to the given
     * value or a new hex UUIDv7.
     *
     * @param array<string, mixed> $claims
     * @param string $type Header `typ` value (use `at+jwt` for RFC 9068 access tokens).
     *
     * @throws JsonException
     */
    public static function mintToken(
        SigningKey $signingKey,
        array $claims,
        int $lifetimeSeconds,
        ?string $jti = null,
        string $type = 'JWT',
    ): string {
        $signingInput = self::signingInput(
            claims: self::issuedClaims(
                claims: $claims,
                lifetimeSeconds: $lifetimeSeconds,
                jti: $jti,
            ),
            algo: $signingKey->algo,
            keyId: $signingKey->keyId,
            type: $type,
        );
        return self::signedToken(
            signingInput: $signingInput,
            algo: $signingKey->algo,
            signature: self::signature(
                algo: $signingKey->algo,
                data: $signingInput,
                secretBytes: $signingKey->secret,
                secretIsDerBytes: true,
            ),
        );
    }

    /**
     * Mints a token using an external StatementSigner (such as an HSM or key
     * file), supporting single algorithms or AlgoPair dual signatures.
     * Returns null if the signer fails to produce a signature.
     *
     * @param array<string, mixed> $claims
     *
     * @throws JsonException
     */
    public static function mintTokenWith(
        StatementSigner $signer,
        ?string $keyId,
        array $claims,
        int $lifetimeSeconds,
        ?string $jti = null,
        string $type = 'JWT',
    ): ?string {
        $algo = $signer->algo();
        $signingInput = self::signingInput(
            claims: self::issuedClaims(
                claims: $claims,
                lifetimeSeconds: $lifetimeSeconds,
                jti: $jti,
            ),
            algo: $algo,
            keyId: $keyId,
            type: $type,
        );
        $signature = $signer->sign(signingInput: $signingInput);
        return $signature === null
            ? null
            : self::signedToken(
                signingInput: $signingInput,
                algo: $algo,
                signature: $signature,
            );
    }

    /**
     * Signs the exact provided claims without adding `iat`, `exp`, or `jti`
     * (useful for externally prescribed formats such as Apple client secrets).
     *
     * @param array<string, mixed> $claims
     *
     * @throws JsonException
     */
    public static function signToken(
        array $claims,
        Algo $algo,
        string $secretBytes,
        int|string|null $keyId = null,
        bool $secretIsDerBytes = true,
        string $type = 'JWT',
    ): string {
        $signingInput = self::signingInput(
            claims: $claims,
            algo: $algo,
            keyId: $keyId === null ? null : (string)$keyId,
            type: $type,
        );
        return self::signedToken(
            signingInput: $signingInput,
            algo: $algo,
            signature: self::signature(
                algo: $algo,
                data: $signingInput,
                secretBytes: $secretBytes,
                secretIsDerBytes: $secretIsDerBytes,
            ),
        );
    }

    /**
     * Adds `iat`, `exp`, and `jti` (using a new UUIDv7 if omitted) to `$claims`.
     *
     * @param array<string, mixed> $claims
     *
     * @return array<string, mixed>
     */
    private static function issuedClaims(
        array $claims,
        int $lifetimeSeconds,
        ?string $jti,
    ): array {
        $now = time();
        return [
            JwtClaim::EXP->value => $now + $lifetimeSeconds,
            JwtClaim::JTI->value => $jti ?? ZanUtils::uuidV7Hex(),
            JwtClaim::IAT->value => $now,
        ] + $claims;
    }

    /**
     * Encodes the JWS signing input (`<base64url header>.<base64url payload>`).
     *
     * @param array<string, mixed> $claims
     *
     * @throws JsonException
     */
    private static function signingInput(
        array $claims,
        Algo|AlgoPair $algo,
        ?string $keyId,
        string $type,
    ): string {
        $header = [
            'alg' => $algo->joseName(),
            'typ' => $type,
        ];
        if ($keyId !== null) {
            $header['kid'] = $keyId;
        }
        return (
            ZanUtils::base64UrlEncode(
                data: json_encode(value: $header, flags: JSON_THROW_ON_ERROR),
            )
                . '.'
                . ZanUtils::base64UrlEncode(
                    data: json_encode(value: $claims, flags: JSON_THROW_ON_ERROR),
                )
        );
    }

    /**
     * Appends the signature to the signing input, converting OpenSSL DER
     * ECDSA signatures (ES256/ES384) to JOSE `r || s` format. AlgoPair
     * signatures are already in wire format.
     */
    private static function signedToken(
        string $signingInput,
        Algo|AlgoPair $algo,
        string $signature,
    ): string {
        $signature = $algo instanceof AlgoPair
            ? $signature
            : match ($algo) {
                Algo::ES256, Algo::ES384 => JoseEcdsa::derToJose(
                    der: $signature,
                    expectedSize: $algo->joseEcdsaSignatureLength(),
                ),
                Algo::EdDSA, Algo::RS256, Algo::ML_DSA_44, Algo::ML_DSA_65, Algo::ML_DSA_87 => $signature,
            };
        return $signingInput
            . '.'
            . ZanUtils::base64UrlEncode(
                data: $signature,
            );
    }

    /** Signs `$data` using an in-memory private key. */
    private static function signature(
        Algo $algo,
        string $data,
        string $secretBytes,
        bool $secretIsDerBytes,
    ): string {
        return match ($algo) {
            // The fastest and best, but not adopted by everyone yet.
            Algo::EdDSA => SodiumUtils::signDetached(
                message: $data,
                secretKey: $secretBytes,
            ),
            // ES256 and ES384 perform decently; RSA is old and slow;
            // ML-DSA signs pure, its PKCS #8 seed key opened by OpenSSL.
            Algo::ES256,
            Algo::ES384,
            Algo::RS256,
            Algo::ML_DSA_44,
            Algo::ML_DSA_65,
            Algo::ML_DSA_87,
                => OpenSslUtils::signData(
                data: $data,
                secret: $secretBytes,
                algo: $algo,
                secretIsDerBytes: $secretIsDerBytes,
            ),
        };
    }
}
