<?php

// zanhosting.zanjwt's words in en, generated: never edited by hand. By owner,
// map, part, form and name. Parts: 1 text, 2 label, 3 help, 4 description.
// Forms (Unicode CLDR plural categories): 1 zero, 2 one, 3 two, 4 few,
// 5 many, 6 other.

declare(strict_types=1);

return [
    'zanhosting.zanjwt' => [
        'JwksKeyField' => [
            4 => [
                6 => [
                    'KID' => 'The key\'s ID, which a token\'s header gives as kid.',
                    'KTY' => 'The key type: OKP (Ed25519), EC (P-256), RSA, or AKP (ML-DSA).',
                    'ALG' => 'The algorithm the key signs with: EdDSA, ES256, RS256, ML-DSA-44, ML-DSA-65 or ML-DSA-87.',
                    'USE' => 'Always sig, because the key is used for signing.',
                    'CRV' => 'The curve of an OKP or EC key: Ed25519 or P-256.',
                    'X' => 'The public key of an OKP key, or the x coordinate of an EC key, base64url-encoded.',
                    'Y' => 'The y coordinate of an EC key, base64url-encoded.',
                    'N' => 'The modulus of an RSA key, base64url-encoded.',
                    'E' => 'The exponent of an RSA key, base64url-encoded.',
                    'PUB' => 'The public key of an AKP (ML-DSA) key, base64url-encoded.',
                ],
            ],
        ],
        'OpenIdConfigurationField' => [
            4 => [
                6 => [
                    'ISSUER' => 'The issuer. Every token carries it as iss, and so does every authorization response. Check that it matches the issuer URL you used for discovery.',
                    'AUTHORIZATION_ENDPOINT' => 'The URL of the authorize endpoint, where you send the user\'s browser to sign in.',
                    'TOKEN_ENDPOINT' => 'The URL of the token endpoint, where an app exchanges a code or its credentials for tokens.',
                    'INTROSPECTION_ENDPOINT' => 'The URL of the introspection endpoint, where an API asks whether a token or key it was given is active (RFC 7662).',
                    'USERINFO_ENDPOINT' => 'The URL of the UserInfo endpoint, which answers an access token with the claims about its user.',
                    'END_SESSION_ENDPOINT' => 'The URL of the logout endpoint, where you send the user\'s browser to sign out (RP-Initiated Logout).',
                    'ZA_ACCOUNT_ENDPOINT' => 'The URL of the account page, where users manage how they sign in and the apps they have authorized.',
                    'JWKS_URI' => 'The URL of the key set, which holds the public keys for checking every token\'s signature.',
                    'RESPONSE_TYPES_SUPPORTED' => 'The response_type values this issuer supports.',
                    'SUBJECT_TYPES_SUPPORTED' => 'The subject types this issuer supports: public, where a user has one sub in every app, or pairwise, where each app sees a sub of its own.',
                    'TOKEN_ENDPOINT_AUTH_METHODS_SUPPORTED' => 'The token endpoint authentication methods this issuer supports.',
                    'TOKEN_ENDPOINT_AUTH_SIGNING_ALG_VALUES_SUPPORTED' => 'The client_assertion signing algorithms this issuer supports.',
                    'INTROSPECTION_ENDPOINT_AUTH_METHODS_SUPPORTED' => 'The introspection endpoint authentication methods this issuer supports.',
                    'GRANT_TYPES_SUPPORTED' => 'The grant_type values this issuer supports.',
                    'CODE_CHALLENGE_METHODS_SUPPORTED' => 'The PKCE code challenge methods this issuer supports.',
                    'PROMPT_VALUES_SUPPORTED' => 'The prompt values this issuer supports.',
                    'SCOPES_SUPPORTED' => 'The OpenID scopes this issuer supports.',
                    'CLAIMS_SUPPORTED' => 'The claims an ID token or the UserInfo response may contain.',
                    'UI_LOCALES_SUPPORTED' => 'The languages the issuer\'s sign-in pages can be shown in, as language tags.',
                    'ID_TOKEN_SIGNING_ALG_VALUES_SUPPORTED' => 'The algorithms an app can choose for its ID tokens. Each app\'s tokens are signed with its chosen algorithm, which is EdDSA by default.',
                    'CLIENT_ID_METADATA_DOCUMENT_SUPPORTED' => 'Whether an app may use the HTTPS URL of its client ID metadata document as its client ID, without registering.',
                    'AUTHORIZATION_RESPONSE_ISS_PARAMETER_SUPPORTED' => 'Whether the redirect back from authorize includes iss alongside code and state (RFC 9207).',
                    'REQUEST_PARAMETER_SUPPORTED' => 'Whether authorize accepts a request object in the request parameter (OpenID Connect Core §6.1). If false, a request that sends one is refused with request_not_supported.',
                    'REQUEST_URI_PARAMETER_SUPPORTED' => 'Whether authorize accepts a request_uri that points to a request object (OpenID Connect Core §6.2). If false, a request that sends one is refused with request_uri_not_supported.',
                ],
            ],
        ],
    ],
];
