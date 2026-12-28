<?php

// zanhosting.zanjwt's words in es, generated: never edited by hand. By site or package name,
// enum name, kind, form and case name. Kinds: 1 text, 2 label, 3 help, 4 description.
// Forms (Unicode CLDR plural categories): 1 zero, 2 one, 3 two, 4 few,
// 5 many, 6 other.

declare(strict_types=1);

return [
    'zanhosting.zanjwt' => [
        'JwksKeyField' => [
            4 => [
                6 => [
                    'KID' => 'El ID de la clave, que el encabezado de un token indica como kid.',
                    'KTY' => 'El tipo de clave: OKP (Ed25519), EC (P-256), RSA o AKP (ML-DSA).',
                    'ALG' => 'El algoritmo con el que firma la clave: EdDSA, ES256, RS256, ML-DSA-44, ML-DSA-65 o ML-DSA-87.',
                    'USE' => 'Siempre sig, porque la clave se usa para firmar.',
                    'CRV' => 'La curva de una clave OKP o EC: Ed25519 o P-256.',
                    'X' => 'La clave pública de una clave OKP, o la coordenada x de una clave EC, codificada en base64url.',
                    'Y' => 'La coordenada y de una clave EC, codificada en base64url.',
                    'N' => 'El módulo de una clave RSA, codificado en base64url.',
                    'E' => 'El exponente de una clave RSA, codificado en base64url.',
                    'PUB' => 'La clave pública de una clave AKP (ML-DSA), codificada en base64url.',
                ],
            ],
        ],
        'OpenIdConfigurationField' => [
            4 => [
                6 => [
                    'ISSUER' => 'El emisor. Cada token lo incluye como iss, al igual que cada respuesta de autorización. Verifica que coincida con la URL del emisor que usaste para el descubrimiento.',
                    'AUTHORIZATION_ENDPOINT' => 'La URL del endpoint de autorización, adonde envías el navegador del usuario para iniciar sesión.',
                    'TOKEN_ENDPOINT' => 'La URL del endpoint de token, donde una app intercambia un código o sus credenciales por tokens.',
                    'INTROSPECTION_ENDPOINT' => 'La URL del endpoint de introspección, donde una API pregunta si está activo un token o una clave que recibió (RFC 7662).',
                    'USERINFO_ENDPOINT' => 'La URL del endpoint de UserInfo, que responde a un token de acceso con los claims sobre su usuario.',
                    'END_SESSION_ENDPOINT' => 'La URL del endpoint de cierre de sesión, adonde envías el navegador del usuario para cerrar sesión (RP-Initiated Logout).',
                    'ZA_ACCOUNT_ENDPOINT' => 'La URL de la página de cuenta, donde los usuarios administran cómo inician sesión y las apps que autorizaron.',
                    'JWKS_URI' => 'La URL del conjunto de claves, que contiene las claves públicas para verificar la firma de cada token.',
                    'RESPONSE_TYPES_SUPPORTED' => 'Los valores de response_type que admite este emisor.',
                    'SUBJECT_TYPES_SUPPORTED' => 'Los tipos de sujeto que admite este emisor: public, donde un usuario tiene un mismo sub en todas las apps, o pairwise, donde cada app ve un sub propio.',
                    'TOKEN_ENDPOINT_AUTH_METHODS_SUPPORTED' => 'Los métodos de autenticación del endpoint de token que admite este emisor.',
                    'TOKEN_ENDPOINT_AUTH_SIGNING_ALG_VALUES_SUPPORTED' => 'Los algoritmos de firma de client_assertion que admite este emisor.',
                    'INTROSPECTION_ENDPOINT_AUTH_METHODS_SUPPORTED' => 'Los métodos de autenticación del endpoint de introspección que admite este emisor.',
                    'GRANT_TYPES_SUPPORTED' => 'Los valores de grant_type que admite este emisor.',
                    'CODE_CHALLENGE_METHODS_SUPPORTED' => 'Los métodos de code challenge de PKCE que admite este emisor.',
                    'PROMPT_VALUES_SUPPORTED' => 'Los valores de prompt que admite este emisor.',
                    'SCOPES_SUPPORTED' => 'Los scopes de OpenID que admite este emisor.',
                    'CLAIMS_SUPPORTED' => 'Los claims que puede contener un token de ID o la respuesta de UserInfo.',
                    'UI_LOCALES_SUPPORTED' => 'Los idiomas en que se pueden mostrar las páginas de inicio de sesión del emisor, como etiquetas de idioma.',
                    'ID_TOKEN_SIGNING_ALG_VALUES_SUPPORTED' => 'Los algoritmos con los que este emisor puede firmar tokens de ID.',
                    'CLIENT_ID_METADATA_DOCUMENT_SUPPORTED' => 'Si una app puede usar la URL HTTPS de su documento de metadatos de client ID como su client ID, sin registrarse.',
                    'AUTHORIZATION_RESPONSE_ISS_PARAMETER_SUPPORTED' => 'Si la redirección de vuelta desde authorize incluye iss junto con code y state (RFC 9207).',
                    'REQUEST_PARAMETER_SUPPORTED' => 'Si authorize acepta un objeto request en el parámetro request (OpenID Connect Core §6.1). Si es false, una solicitud que envíe uno se rechaza con request_not_supported.',
                    'REQUEST_URI_PARAMETER_SUPPORTED' => 'Si authorize acepta un request_uri que apunte a un objeto request (OpenID Connect Core §6.2). Si es false, una solicitud que envíe uno se rechaza con request_uri_not_supported.',
                ],
            ],
        ],
    ],
];
