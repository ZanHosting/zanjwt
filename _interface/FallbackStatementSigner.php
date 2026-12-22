<?php

declare(strict_types=1);

namespace ZanHosting\ZanJwt\_interface;

/**
 * A signer that may sign another way when its own way fails: a pair of
 * keys whose second key cannot sign now, while the reader still takes
 * the first key alone. The algorithm, and so the statement's header, is
 * the fallback's own, so a caller mints the whole statement again with
 * it rather than putting another signature under the same header.
 */
interface FallbackStatementSigner extends StatementSigner
{
    /**
     * The signer to mint with when sign() gave null; null when there is
     * none and the statement cannot be made now.
     */
    public function fallback(): ?StatementSigner;
}
