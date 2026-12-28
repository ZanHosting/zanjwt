<?php

declare(strict_types=1);

namespace ZanHosting\ZanJwt\_enum;

use ZanHosting\ZanJwt\ZanJwt;
use ZanHosting\ZanLingo\_attribute\PackageTexts;
use ZanHosting\ZanLingo\_interface\LocalizedString;
use ZanHosting\ZanUtils\_interface\Field;

/**
 * OpenID Connect Discovery document fields (Discovery §3), both as published
 * by an issuer and as parsed into `OpenIdConfiguration`.
 */
#[PackageTexts(ZanJwt::class)]
enum OpenIdConfigurationField: string implements Field, LocalizedString
{
    case ISSUER = 'issuer';
    case AUTHORIZATION_ENDPOINT = 'authorization_endpoint';
    case TOKEN_ENDPOINT = 'token_endpoint';
    case INTROSPECTION_ENDPOINT = 'introspection_endpoint';
    case USERINFO_ENDPOINT = 'userinfo_endpoint';
    case END_SESSION_ENDPOINT = 'end_session_endpoint';
    case ZA_ACCOUNT_ENDPOINT = 'za_account_endpoint';
    case JWKS_URI = 'jwks_uri';
    case RESPONSE_TYPES_SUPPORTED = 'response_types_supported';
    case SUBJECT_TYPES_SUPPORTED = 'subject_types_supported';
    case TOKEN_ENDPOINT_AUTH_METHODS_SUPPORTED = 'token_endpoint_auth_methods_supported';
    case TOKEN_ENDPOINT_AUTH_SIGNING_ALG_VALUES_SUPPORTED = 'token_endpoint_auth_signing_alg_values_supported';
    case INTROSPECTION_ENDPOINT_AUTH_METHODS_SUPPORTED = 'introspection_endpoint_auth_methods_supported';
    case GRANT_TYPES_SUPPORTED = 'grant_types_supported';
    case CODE_CHALLENGE_METHODS_SUPPORTED = 'code_challenge_methods_supported';
    case PROMPT_VALUES_SUPPORTED = 'prompt_values_supported';
    case SCOPES_SUPPORTED = 'scopes_supported';
    case CLAIMS_SUPPORTED = 'claims_supported';
    case UI_LOCALES_SUPPORTED = 'ui_locales_supported';
    case ID_TOKEN_SIGNING_ALG_VALUES_SUPPORTED = 'id_token_signing_alg_values_supported';
    case CLIENT_ID_METADATA_DOCUMENT_SUPPORTED = 'client_id_metadata_document_supported';
    case AUTHORIZATION_RESPONSE_ISS_PARAMETER_SUPPORTED = 'authorization_response_iss_parameter_supported';
    case REQUEST_PARAMETER_SUPPORTED = 'request_parameter_supported';
    case REQUEST_URI_PARAMETER_SUPPORTED = 'request_uri_parameter_supported';
}
