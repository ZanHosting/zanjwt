<?php

declare(strict_types=1);

namespace ZanHosting\ZanJwt\_interface;

use ZanHosting\ZanCrypto\_enum\Algo;
use ZanHosting\ZanCrypto\_enum\AlgoPair;

/**
 * Signs tokens using a private key held outside PHP memory (such as a key
 * file, TPM, or HSM) for `ZanJwtMinter::mintTokenWith()`, including RFC 7523
 * `private_key_jwt` client assertions.
 */
interface StatementSigner
{
    /** Returns the credential's signing algorithm or algorithm pair. */
    public function algo(): Algo|AlgoPair;

    /**
     * Returns the raw JWS signature over the signing input (DER for ES256,
     * which the minter converts to JOSE format; concatenated signatures for
     * an AlgoPair), or null if signing is currently unavailable.
     */
    public function sign(string $signingInput): ?string;
}
