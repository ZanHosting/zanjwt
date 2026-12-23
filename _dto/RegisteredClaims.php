<?php

declare(strict_types=1);

namespace ZanHosting\ZanJwt\_dto;

use ZanHosting\ZanJwt\_enum\JwtClaim;

/**
 * Standard registered JWT claims (RFC 7519 §4.1) present on every verified
 * token: issuer, subject, audience, issued-at, expiration, and optional token ID.
 * Specific token types extend this class with their own claims.
 */
abstract readonly class RegisteredClaims
{
    public string $iss;
    public string $sub;
    public string|array $aud;
    public int $iat;
    public int $exp;
    public ?string $jti;

    /** @param array<string, mixed> $claims A verified token's claims. */
    public function __construct(array $claims)
    {
        $this->iss = $claims[JwtClaim::ISS->value];
        $this->sub = $claims[JwtClaim::SUB->value];
        $this->aud = $claims[JwtClaim::AUD->value];
        $this->iat = $claims[JwtClaim::IAT->value];
        $this->exp = $claims[JwtClaim::EXP->value];
        $this->jti = $claims[JwtClaim::JTI->value] ?? null;
    }
}
