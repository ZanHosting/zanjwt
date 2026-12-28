<?php

declare(strict_types=1);

namespace ZanHosting\ZanJwt\_dto;

/**
 * Outcome of JWT verification.
 * On failure, only `$errorMessage` is set while `$header`, `$payload`
 * and `$signature` remain null so callers cannot accidentally treat
 * untrusted parse output as verified claims. On success, `$errorMessage` is
 * null and all token fields are populated.
 */
final class ValidateTokenResult
{
    /**
     * Decoded JWT header. Null unless isValid().
     *
     * @var null|array<string, mixed>
     */
    public private(set) ?array $header = null;

    /**
     * Decoded JWT payload. Null unless isValid().
     *
     * @var null|array<string, mixed>
     */
    public private(set) ?array $payload = null;

    /**
     * Compact JWT signature segment (base64url). Null unless isValid().
     */
    public private(set) ?string $signature = null;

    /**
     * Error message if validation failed; null on success.
     */
    public private(set) ?string $errorMessage = null;

    /** True when it failed because the issuer's key set could not be loaded, so nothing was checked. */
    public private(set) bool $keysNotLoaded = false;

    /** @internal */
    public static function fail(string $errorMessage, bool $keysNotLoaded = false): self
    {
        $result = new self();
        $result->errorMessage = $errorMessage;
        $result->keysNotLoaded = $keysNotLoaded;
        return $result;
    }

    /**
     * @param array<string, mixed> $header
     * @param array<string, mixed> $payload
     *
     * @internal
     */
    public static function success(
        array $header,
        array $payload,
        string $signature,
    ): self {
        $result = new self();
        $result->header = $header;
        $result->payload = $payload;
        $result->signature = $signature;
        return $result;
    }

    /**
     * True only when the token fully verified (sig + claims).
     */
    public function isValid(): bool
    {
        return $this->errorMessage === null && $this->payload !== null;
    }

    public function isFailed(): bool
    {
        return !$this->isValid();
    }
}
