<?php

declare(strict_types=1);

namespace ZanHosting\ZanJwt\_dto;

use SensitiveParameter;
use ZanHosting\ZanCrypto\_enum\Algo;

/**
 * Active signing key: its key ID (emitted in the token's `kid` header),
 * algorithm, and loaded private key material.
 */
final readonly class SigningKey
{
    public function __construct(
        public string $keyId,
        public Algo $algo,
        #[SensitiveParameter] public string $secret,
    ) {}

    /** Prevent the private key from leaking into logs or var_dump output. */
    public function __debugInfo(): array
    {
        return ['keyId' => $this->keyId, 'algo' => $this->algo];
    }
}
