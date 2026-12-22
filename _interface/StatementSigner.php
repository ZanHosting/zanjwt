<?php

declare(strict_types=1);

namespace ZanHosting\ZanJwt\_interface;

use ZanHosting\ZanCrypto\_enum\Algo;
use ZanHosting\ZanCrypto\_enum\AlgoPair;

/**
 * What signs a token with a private key held outside this worker's
 * memory, for ZanJwtMinter::mintTokenWith(): a key file, a TPM, or a key
 * service such as an HSM. A program's statements (private_key_jwt, RFC
 * 7523) are signed this way, with the key its credential names.
 */
interface StatementSigner
{
    /** The algorithm the signatures are made with, or the pair of them: the credential's. */
    public function algo(): Algo|AlgoPair;

    /**
     * The raw signature over a statement's signing input, as JWS takes it
     * (DER for ES256, which the minter turns into JOSE form; for a pair,
     * both signatures as AlgoPair lays them out); null when the signer
     * cannot sign now.
     */
    public function sign(string $signingInput): ?string;
}
