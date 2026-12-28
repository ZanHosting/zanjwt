<?php

declare(strict_types=1);

namespace ZanHosting\ZanJwt\_dto;

use ZanHosting\ZanCrypto\_enum\Algo;
use ZanHosting\ZanCrypto\_enum\AlgoPair;
use ZanHosting\ZanJwt\_enum\JwksKeyField;
use function is_array;
use function is_string;

/**
 * Public key entry from a JSON Web Key Set (RFC 7517): key ID, type, optional
 * algorithm (Microsoft omits `alg`), and base64url-encoded key parameters
 * (OKP/EC curve and coordinates, RSA modulus/exponent, or AKP `pub` for ML-DSA
 * per RFC 9964).
 */
final readonly class JwksKey
{
    public function __construct(
        public string $kid,
        public string $kty,
        public ?string $alg,
        public string $use = 'sig',
        public ?string $crv = null,
        public ?string $x = null,
        public ?string $y = null,
        public ?string $n = null,
        public ?string $e = null,
        public ?string $pub = null,
    ) {}

    /**
     * Parses a JWK entry from an issuer's JWKS. Returns null if `kid` or `kty`
     * is missing or not a string; non-string key parameters are treated as absent.
     */
    public static function fromJson(mixed $key): ?self
    {
        if (!is_array(value: $key)) {
            return null;
        }
        $kid = self::text(key: $key, field: JwksKeyField::KID);
        $kty = self::text(key: $key, field: JwksKeyField::KTY);
        $alg = self::text(key: $key, field: JwksKeyField::ALG);
        if ($kid === null || $kty === null) {
            return null;
        }
        $use = self::text(key: $key, field: JwksKeyField::USE);
        return new self(
            kid: $kid,
            kty: $kty,
            alg: $alg,
            use: $use ?? 'sig',
            crv: self::text(key: $key, field: JwksKeyField::CRV),
            x: self::text(key: $key, field: JwksKeyField::X),
            y: self::text(key: $key, field: JwksKeyField::Y),
            n: self::text(key: $key, field: JwksKeyField::N),
            e: self::text(key: $key, field: JwksKeyField::E),
            pub: self::text(key: $key, field: JwksKeyField::PUB),
        );
    }

    /**
     * Serializes the key as a plain JWK array suitable for caching; `fromJson()`
     * reconstructs an identical key from it.
     *
     * @return array<string, string|null>
     */
    public function toArray(): array
    {
        return [
            JwksKeyField::KID->value => $this->kid,
            JwksKeyField::KTY->value => $this->kty,
            JwksKeyField::ALG->value => $this->alg,
            JwksKeyField::USE->value => $this->use,
            JwksKeyField::CRV->value => $this->crv,
            JwksKeyField::X->value => $this->x,
            JwksKeyField::Y->value => $this->y,
            JwksKeyField::N->value => $this->n,
            JwksKeyField::E->value => $this->e,
            JwksKeyField::PUB->value => $this->pub,
        ];
    }

    /**
     * Returns true if this key may verify tokens signed with `$algo`,
     * checking its explicit `alg` (if present) or falling back to matching
     * key type and curve (RFC 7517 §4.4). AKP keys must explicitly name their
     * algorithm (RFC 9964 §2), including AlgoPair keys.
     */
    public function fits(Algo|AlgoPair $algo): bool
    {
        if ($algo instanceof AlgoPair) {
            return (
                $this->alg === $algo->joseName()
                    && $this->kty === $algo->jwkKeyType()
            );
        }
        if ($this->alg !== null) {
            return (
                $this->alg === $algo->joseName()
                    && $this->kty === $algo->jwkKeyType()
            );
        }
        if ($algo->isMlDsa()) {
            return false;
        }
        $sameType = $this->kty === $algo->jwkKeyType();
        return $algo === Algo::RS256
            ? $sameType
            : $sameType
            && $this->crv === $algo->jwkCurve();
    }

    private static function text(array $key, JwksKeyField $field): ?string
    {
        $value = $key[$field->value] ?? null;
        return is_string(value: $value) ? $value : null;
    }
}
