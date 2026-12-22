<?php

declare(strict_types=1);

namespace ZanHosting\ZanJwt\_dto;

use ZanHosting\ZanJwt\_enum\JwtClaim;

/**
 * The registered claims (RFC 7519 §4.1) every verified token carries:
 * who issued it, about whom, for whom, when, until when, and its id.
 * A token kind's claims extend this with its own.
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
