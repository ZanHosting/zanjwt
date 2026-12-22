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
 * Makes signed JWTs (RFC 7519): with a private key handed in, or through a
 * StatementSigner that holds its key elsewhere. It needs nothing set up;
 * where a key comes from and how it is kept is the caller's. Checking
 * tokens is ZanJwt's.
 */
final class ZanJwtMinter
{
    /**
     * A token with these claims, signed with a key held here. Its time
     * claims are made here: issued
     * now, expiring `$lifetimeSeconds` later. Its ID, `jti`, is the one
     * given, for a caller that keeps or names its tokens' IDs; otherwise a
     * new UUIDv7 in hex.
     *
     * @param array<string, mixed> $claims
     * @param string $type The header's `typ`: an access token's is
     *     `at+jwt` (RFC 9068).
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
     * A token minted as mintToken() mints one, signed by something that
     * holds the private key outside this worker, such as an HSM or a key
     * file, with one signature or a pair of them (AlgoPair); null when it
     * gives no signature.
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
     * A token of exactly these claims, for a format someone else
     * prescribes, such as Apple's client secret.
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
     * The claims with their time claims and ID: issued now, expiring
     * `$lifetimeSeconds` later, under the ID given or a new UUIDv7.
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
     * The header and claims as a token signs them, `<header>.<claims>`.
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
     * The token: its signing input and signature. An ES256 or ES384
     * signature comes from OpenSSL as DER, and a token holds it as R and
     * S (JOSE); a pair's signatures come as the token holds them.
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

    /** The signature over `$data` with a private key held here. */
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
