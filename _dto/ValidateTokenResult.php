<?php

declare(strict_types=1);

namespace ZanHosting\ZanJwt\_dto;

/**
 * Outcome of JWT verification.
 * On failure, only `$errorMessage` is set while `$header`, `$payload`,
 * `$signature`, and `$data` remain null so callers cannot accidentally treat
 * untrusted parse output as verified claims. On success, `$errorMessage` is
 * null and all token fields are populated.
 */
final class ValidateTokenResult
{
    /**
     * Verified JWT claims (same as payload on success). Null unless isValid().
     *
     * @var null|array<string, mixed>
     */
    public ?array $data = null;

    /**
     * Decoded JWT header. Null unless isValid().
     *
     * @var null|array<string, mixed>
     */
    public ?array $header = null;

    /**
     * Decoded JWT payload. Null unless isValid().
     *
     * @var null|array<string, mixed>
     */
    public ?array $payload = null;

    /**
     * Compact JWT signature segment (base64url). Null unless isValid().
     */
    public ?string $signature = null;

    /**
     * Error message if validation failed; null on success.
     */
    public ?string $errorMessage = null;

    public static function fail(string $errorMessage): self
    {
        $result = new self();
        $result->errorMessage = $errorMessage;
        return $result;
    }

    /**
     * @param array<string, mixed> $header
     * @param array<string, mixed> $payload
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
        $result->data = $payload;
        return $result;
    }

    /**
     * True only when the token fully verified (sig + claims).
     */
    public function isValid(): bool
    {
        return $this->errorMessage === null && $this->data !== null;
    }

    public function isFailed(): bool
    {
        return !$this->isValid();
    }
}
