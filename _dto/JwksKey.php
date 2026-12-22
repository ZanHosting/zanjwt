<?php

declare(strict_types=1);

namespace ZanHosting\ZanJwt\_dto;

use ZanHosting\ZanCrypto\_enum\Algo;
use ZanHosting\ZanCrypto\_enum\AlgoPair;
use ZanHosting\ZanJwt\_enum\JwksKeyField;
use function is_array;
use function is_string;

/**
 * A public key as a JSON Web Key Set lists it (RFC 7517): its id, type
 * and the algorithm it names, if any (Microsoft's name none), then the
 * numbers of its kind, an OKP or EC key's curve and point, an RSA
 * key's modulus and exponent, or an AKP key's public key (RFC 9964, for
 * ML-DSA), each base64url.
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
     * A key from an issuer's key set; null when it is not one a token can
     * be checked with, since its id or type is not text. A number that is
     * not text counts as absent.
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
     * The key as a JSON Web Key lists it, for a cache that keeps plain
     * values only: fromJson() builds the same key from it.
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
     * Whether a token signed with `algo` may be checked with this key:
     * the algorithm the key names, or, as a key need not name one (RFC
     * 7517 section 4.4), the type and curve that algorithm's keys have.
     * An AKP key must name its algorithm (RFC 9964 §2), so one that does
     * not fits none; a pair's key is an AKP key that names the pair.
     */
    public function fits(Algo|AlgoPair $algo): bool
    {
        if ($algo instanceof AlgoPair) {
            return (
                $this->alg === $algo->joseName()
                    && $this->kty === $algo->jwtKeyType()
            );
        }
        if ($this->alg !== null) {
            return (
                $this->alg === $algo->joseName()
                    && $this->kty === $algo->jwtKeyType()
            );
        }
        if ($algo->isMlDsa()) {
            return false;
        }
        $sameType = $this->kty === $algo->jwtKeyType();
        return $algo === Algo::RS256
            ? $sameType
            : $sameType
            && $this->crv === $algo->jwtCurve();
    }

    private static function text(array $key, JwksKeyField $field): ?string
    {
        $value = $key[$field->value] ?? null;
        return is_string(value: $value) ? $value : null;
    }
}
