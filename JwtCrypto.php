<?php

declare(strict_types=1);

namespace ZanHosting\ZanJwt;

use RuntimeException;
use ZanHosting\ZanCrypto\_enum\Algo;
use ZanHosting\ZanCrypto\_enum\AlgoPair;
use ZanHosting\ZanCrypto\OpenSslUtils;
use ZanHosting\ZanCrypto\SubjectPublicKeyInfo;
use ZanHosting\ZanJwt\_dto\JwksKey;
use ZanHosting\ZanUtils\ZanUtils;
use function bin2hex;
use function ltrim;
use function openssl_pkey_get_details;
use function openssl_pkey_get_public;
use function str_pad;
use function strlen;
use const STR_PAD_LEFT;

/**
 * Bidirectional bridge between raw/OpenSSL key material and JWT JWK fields.
 */
final class JwtCrypto
{
    /**
     * Converts a public key into a JWK suitable for publishing in a JWKS.
     *
     * @param string $publicKey Raw 32-byte key for EdDSA, raw public key for
     *     ML-DSA, SPKI DER for ES256/ES384/RS256, or concatenated raw public
     *     keys for an AlgoPair.
     */
    public static function publishedKey(
        string $keyId,
        Algo|AlgoPair $algo,
        string $publicKey,
    ): JwksKey {
        if ($algo instanceof AlgoPair) {
            // Encode as an AKP key matching the IETF composite key layout.
            return new JwksKey(
                kid: $keyId,
                kty: $algo->jwkKeyType(),
                alg: $algo->joseName(),
                pub: ZanUtils::base64UrlEncode(data: $publicKey),
            );
        }
        if ($algo === Algo::EdDSA) {
            return new JwksKey(
                kid: $keyId,
                kty: $algo->jwkKeyType(),
                alg: $algo->joseName(),
                crv: $algo->jwkCurve(),
                x: ZanUtils::base64UrlEncode(data: $publicKey),
            );
        }
        if ($algo->isMlDsa()) {
            // RFC 9964 §2: key type AKP with explicit `alg` and raw key in `pub`.
            return new JwksKey(
                kid: $keyId,
                kty: $algo->jwkKeyType(),
                alg: $algo->joseName(),
                pub: ZanUtils::base64UrlEncode(data: $publicKey),
            );
        }
        $resource = openssl_pkey_get_public(
            OpenSslUtils::derToPemPublicKey($publicKey),
        );
        if ($resource === false) {
            throw new RuntimeException(
                'Failed to create openssl key resource: '
                    . OpenSslUtils::getErrorStack()
                    . ' Public Key: '
                    . bin2hex($publicKey),
            );
        }

        $details = openssl_pkey_get_details($resource);
        if ($details === false) {
            throw new RuntimeException(
                'Failed to create openssl details array: ' . OpenSslUtils::getErrorStack(),
            );
        }

        $coordinateLength = $algo->ecCoordinateLength();
        if ($coordinateLength !== null) {
            // Left-pad coordinates to full curve width (RFC 7518 §6.2.1.2) because OpenSSL omits leading zeros.
            return new JwksKey(
                kid: $keyId,
                kty: $algo->jwkKeyType(),
                alg: $algo->joseName(),
                crv: $algo->jwkCurve(),
                x: ZanUtils::base64UrlEncode(
                    data: str_pad(
                        string: $details['ec']['x'],
                        length: $coordinateLength,
                        pad_string: "\x00",
                        pad_type: STR_PAD_LEFT,
                    ),
                ),
                y: ZanUtils::base64UrlEncode(
                    data: str_pad(
                        string: $details['ec']['y'],
                        length: $coordinateLength,
                        pad_string: "\x00",
                        pad_type: STR_PAD_LEFT,
                    ),
                ),
            );
        }

        // RSA modulus may have a leading \0 to force unsigned interpretation.
        // JWK requires unsigned big‑endian, so we strip it.
        return new JwksKey(
            kid: $keyId,
            kty: $algo->jwkKeyType(),
            alg: $algo->joseName(),
            n: ZanUtils::base64UrlEncode(
                data: ltrim($details['rsa']['n'], "\0"),
            ),
            e: ZanUtils::base64UrlEncode(data: $details['rsa']['e']),
        );
    }

    /**
     * Converts a JWK into the public key format expected by signature verification:
     * - EdDSA: raw 32-byte public key
     * - ES256 / ES384 / RS256 / ML-DSA: SPKI PEM
     * - AlgoPair: concatenated raw public keys matching the pair's total length
     */
    public static function jwkToVerifyMaterial(
        Algo|AlgoPair $algo,
        JwksKey $key,
    ): ?string {
        if ($algo instanceof AlgoPair) {
            $publicKeys = $key->pub === null
                ? null
                : ZanUtils::base64UrlDecode(data: $key->pub);
            $pairLength =
                $algo->firstPublicKeyLength()
                + $algo->secondPublicKeyLength();
            return $publicKeys !== null
            && strlen(string: $publicKeys) === $pairLength
                ? $publicKeys
                : null;
        }
        return match ($algo) {
            Algo::ML_DSA_44, Algo::ML_DSA_65, Algo::ML_DSA_87 => self::jwkToPubKeyPemMlDsa(
                algo: $algo,
                key: $key,
            ),
            Algo::EdDSA => self::jwkToPubKeyBytesEdDSA(
                key: $key,
            ),
            Algo::ES256, Algo::ES384 => self::jwkToPubKeyPemEc(
                algo: $algo,
                key: $key,
            ),
            Algo::RS256 => self::jwkToPubKeyPemRS256(
                key: $key,
            ),
        };
    }

    /**
     * Converts a raw public key (such as one half of an AlgoPair) into
     * verification format: raw 32 bytes for EdDSA, or SPKI PEM for ML-DSA.
     * Returns null if the byte length does not match or the algorithm does
     * not store raw keys in pairs.
     *
     * @internal
     */
    public static function rawToVerifyMaterial(Algo $algo, string $publicKey): ?string
    {
        if ($algo === Algo::EdDSA) {
            return strlen(string: $publicKey) === 32 ? $publicKey : null;
        }
        $der = $algo->isMlDsa()
            ? SubjectPublicKeyInfo::mlDsa(algo: $algo, publicKey: $publicKey)
            : null;
        return $der === null ? null : OpenSslUtils::derToPemPublicKey(der: $der);
    }

    /** Converts an AKP JWK's `pub` field to SPKI PEM, or returns null if the length does not match. */
    private static function jwkToPubKeyPemMlDsa(Algo $algo, JwksKey $key): ?string
    {
        $publicKey = $key->pub === null
            ? null
            : ZanUtils::base64UrlDecode(data: $key->pub);
        $der = $publicKey === null
            ? null
            : SubjectPublicKeyInfo::mlDsa(algo: $algo, publicKey: $publicKey);
        return $der === null ? null : OpenSslUtils::derToPemPublicKey(der: $der);
    }

    private static function jwkToPubKeyBytesEdDSA(JwksKey $key): ?string
    {
        if ($key->x === null) {
            return null;
        }

        return ZanUtils::base64UrlDecode(
            data: $key->x,
        );
    }

    /**
     * Converts an ES256 (P-256) or ES384 (P-384) JWK (`x`, `y`) to SPKI PEM.
     * Expects base64url-encoded coordinates and left-pads each to full curve
     * width because some issuers omit leading zero bytes.
     */
    private static function jwkToPubKeyPemEc(Algo $algo, JwksKey $key): ?string
    {
        $length = $algo->ecCoordinateLength();
        if ($length === null || $key->x === null || $key->y === null) {
            return null;
        }
        $x = ZanUtils::base64UrlDecode(data: $key->x);
        $y = ZanUtils::base64UrlDecode(data: $key->y);
        if (
            $x === null
            || $y === null
            || strlen(string: $x) > $length
            || strlen(string: $y) > $length
        ) {
            return null;
        }
        // Uncompressed EC point: 0x04 || X || Y
        $point =
            "\x04"
            . str_pad(
                string: $x,
                length: $length,
                pad_string: "\x00",
                pad_type: STR_PAD_LEFT,
            )
            . str_pad(
                string: $y,
                length: $length,
                pad_string: "\x00",
                pad_type: STR_PAD_LEFT,
            );
        $der = $algo === Algo::ES384
            ? SubjectPublicKeyInfo::p384(ecPoint: $point)
            : SubjectPublicKeyInfo::p256(ecPoint: $point);
        return $der === null ? null : OpenSslUtils::derToPemPublicKey(der: $der);
    }

    /**
     * RS256 JWK (n,e) → SPKI PEM.
     * Expects base64url n/e.
     */
    private static function jwkToPubKeyPemRS256(JwksKey $key): ?string
    {
        if ($key->n === null || $key->e === null) {
            return null;
        }

        $n = ZanUtils::base64UrlDecode(
            data: $key->n,
        );
        $e = ZanUtils::base64UrlDecode(
            data: $key->e,
        );

        if ($n === null || $e === null) {
            return null;
        }

        if ($n === '' || $e === '') {
            return null;
        }

        return OpenSslUtils::derToPemPublicKey(
            der: SubjectPublicKeyInfo::rsa(
                rsaPublicKey: SubjectPublicKeyInfo::rsaPublicKey(
                    modulus: $n,
                    exponent: $e,
                ),
            ),
        );
    }
}
