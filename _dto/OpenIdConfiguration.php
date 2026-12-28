<?php

declare(strict_types=1);

namespace ZanHosting\ZanJwt\_dto;

use ZanHosting\ZanJwt\_enum\OpenIdConfigurationField;
use function is_array;
use function is_string;

/**
 * Subset of an OpenID Connect Discovery document (Discovery §3) used by
 * ZanJwt and OIDC clients. Non-string fields are treated as absent and lists
 * keep only string entries so malformed issuer metadata fails with explicit
 * checks rather than TypeErrors.
 */
final readonly class OpenIdConfiguration
{
    /**
     * @param list<string> $id_token_signing_alg_values_supported
     * @param list<string> $code_challenge_methods_supported
     * @param list<string> $token_endpoint_auth_methods_supported Client
     *     authentication methods supported at the token endpoint; empty if
     *     omitted (RFC 8414 defaults to HTTP Basic).
     * @param list<string> $ui_locales_supported Supported UI locales as
     *     BCP 47 tags; empty if omitted.
     */
    public function __construct(
        public ?string $issuer,
        public ?string $authorization_endpoint,
        public ?string $token_endpoint,
        public ?string $introspection_endpoint,
        public ?string $end_session_endpoint,
        /** ZanAuth extension: URL of the user's hosted account page. */ public ?string $za_account_endpoint,
        public ?string $jwks_uri,
        public array $id_token_signing_alg_values_supported,
        public array $code_challenge_methods_supported,
        public array $token_endpoint_auth_methods_supported,
        public array $ui_locales_supported,
    ) {}

    /** @param array $document The decoded JSON object. */
    public static function fromJson(array $document): self
    {
        return new self(
            issuer: self::text(
                document: $document,
                field: OpenIdConfigurationField::ISSUER,
            ),
            authorization_endpoint: self::text(
                document: $document,
                field: OpenIdConfigurationField::AUTHORIZATION_ENDPOINT,
            ),
            token_endpoint: self::text(
                document: $document,
                field: OpenIdConfigurationField::TOKEN_ENDPOINT,
            ),
            introspection_endpoint: self::text(
                document: $document,
                field: OpenIdConfigurationField::INTROSPECTION_ENDPOINT,
            ),
            end_session_endpoint: self::text(
                document: $document,
                field: OpenIdConfigurationField::END_SESSION_ENDPOINT,
            ),
            za_account_endpoint: self::text(
                document: $document,
                field: OpenIdConfigurationField::ZA_ACCOUNT_ENDPOINT,
            ),
            jwks_uri: self::text(
                document: $document,
                field: OpenIdConfigurationField::JWKS_URI,
            ),
            id_token_signing_alg_values_supported: self::texts(
                document: $document,
                field: OpenIdConfigurationField::ID_TOKEN_SIGNING_ALG_VALUES_SUPPORTED,
            ),
            code_challenge_methods_supported: self::texts(
                document: $document,
                field: OpenIdConfigurationField::CODE_CHALLENGE_METHODS_SUPPORTED,
            ),
            token_endpoint_auth_methods_supported: self::texts(
                document: $document,
                field: OpenIdConfigurationField::TOKEN_ENDPOINT_AUTH_METHODS_SUPPORTED,
            ),
            ui_locales_supported: self::texts(
                document: $document,
                field: OpenIdConfigurationField::UI_LOCALES_SUPPORTED,
            ),
        );
    }

    /**
     * Serializes the document as a plain array suitable for caching;
     * `fromJson()` reconstructs an identical instance from it.
     *
     * @return array<string, string|list<string>|null>
     */
    public function toArray(): array
    {
        return [
            OpenIdConfigurationField::ISSUER->value => $this->issuer,
            OpenIdConfigurationField::AUTHORIZATION_ENDPOINT->value => $this->authorization_endpoint,
            OpenIdConfigurationField::TOKEN_ENDPOINT->value => $this->token_endpoint,
            OpenIdConfigurationField::INTROSPECTION_ENDPOINT->value => $this->introspection_endpoint,
            OpenIdConfigurationField::END_SESSION_ENDPOINT->value => $this->end_session_endpoint,
            OpenIdConfigurationField::ZA_ACCOUNT_ENDPOINT->value => $this->za_account_endpoint,
            OpenIdConfigurationField::JWKS_URI->value => $this->jwks_uri,
            OpenIdConfigurationField::ID_TOKEN_SIGNING_ALG_VALUES_SUPPORTED->value =>
                $this->id_token_signing_alg_values_supported,
            OpenIdConfigurationField::CODE_CHALLENGE_METHODS_SUPPORTED->value =>
                $this->code_challenge_methods_supported,
            OpenIdConfigurationField::TOKEN_ENDPOINT_AUTH_METHODS_SUPPORTED->value =>
                $this->token_endpoint_auth_methods_supported,
            OpenIdConfigurationField::UI_LOCALES_SUPPORTED->value => $this->ui_locales_supported,
        ];
    }

    private static function text(
        array $document,
        OpenIdConfigurationField $field,
    ): ?string {
        $value = $document[$field->value] ?? null;
        return is_string(value: $value) ? $value : null;
    }

    /**
     * @return list<string>
     */
    private static function texts(
        array $document,
        OpenIdConfigurationField $field,
    ): array {
        $values = $document[$field->value] ?? null;
        if (!is_array(value: $values)) {
            return [];
        }
        $texts = [];
        foreach ($values as $value) {
            if (is_string(value: $value)) {
                $texts[] = $value;
            }
        }
        return $texts;
    }
}
