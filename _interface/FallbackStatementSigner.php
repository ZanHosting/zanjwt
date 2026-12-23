<?php

declare(strict_types=1);

namespace ZanHosting\ZanJwt\_interface;

/**
 * StatementSigner with an optional fallback (for example, falling back from a
 * dual-key pair to the first key alone while the second cannot sign). Because
 * the fallback uses a different algorithm header, callers must re-mint the
 * entire statement rather than swapping only the signature.
 */
interface FallbackStatementSigner extends StatementSigner
{
    /**
     * Returns the fallback signer to retry with when `sign()` returns null,
     * or null if no fallback is available.
     */
    public function fallback(): ?StatementSigner;
}
