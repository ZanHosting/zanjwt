<?php

declare(strict_types=1);

namespace ZanHosting\ZanJwt\_dto;

use SensitiveParameter;
use ZanHosting\ZanCrypto\_enum\Algo;

/**
 * A key a token is signed with today: its id, which the token's `kid`
 * names, its algorithm, and the opened private key.
 */
final readonly class SigningKey
{
    public function __construct(
        public string $keyId,
        public Algo $algo,
        #[SensitiveParameter] public string $secret,
    ) {}

    /** Never let the private key reach a log or a dump. */
    public function __debugInfo(): array
    {
        return ['keyId' => $this->keyId, 'algo' => $this->algo];
    }
}
