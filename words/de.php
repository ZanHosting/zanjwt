<?php

// zanhosting.zanjwt's words in de, generated: never edited by hand. By site or package name,
// enum name, kind, form and case name. Kinds: 1 text, 2 label, 3 help, 4 description.
// Forms (Unicode CLDR plural categories): 1 zero, 2 one, 3 two, 4 few,
// 5 many, 6 other.

declare(strict_types=1);

return [
    'zanhosting.zanjwt' => [
        'JwksKeyField' => [
            4 => [
                6 => [
                    'KID' => 'Die ID des Schlüssels, die im Header eines Tokens als kid angegeben wird.',
                    'KTY' => 'Der Schlüsseltyp: OKP (Ed25519), EC (P-256), RSA oder AKP (ML-DSA).',
                    'ALG' => 'Der Algorithmus, mit dem der Schlüssel signiert: EdDSA, ES256, RS256, ML-DSA-44, ML-DSA-65 oder ML-DSA-87.',
                    'USE' => 'Immer sig, da der Schlüssel zum Signieren verwendet wird.',
                    'CRV' => 'Die Kurve eines OKP- oder EC-Schlüssels: Ed25519 oder P-256.',
                    'X' => 'Der öffentliche Schlüssel eines OKP-Schlüssels oder die x-Koordinate eines EC-Schlüssels, base64url-kodiert.',
                    'Y' => 'Die y-Koordinate eines EC-Schlüssels, base64url-kodiert.',
                    'N' => 'Der Modulus eines RSA-Schlüssels, base64url-kodiert.',
                    'E' => 'Der Exponent eines RSA-Schlüssels, base64url-kodiert.',
                    'PUB' => 'Der öffentliche Schlüssel eines AKP-Schlüssels (ML-DSA), base64url-kodiert.',
                ],
            ],
        ],
        'OpenIdConfigurationField' => [
            4 => [
                6 => [
                    'ISSUER' => 'Der Aussteller. Jedes Token enthält ihn als iss, ebenso jede Autorisierungsantwort. Prüfe, ob er mit der Aussteller-URL übereinstimmt, die du für Discovery verwendet hast.',
                    'AUTHORIZATION_ENDPOINT' => 'Die URL des authorize-Endpunkts, wohin du den Browser des Nutzers zum Anmelden schickst.',
                    'TOKEN_ENDPOINT' => 'Die URL des Token-Endpunkts, an dem eine App einen Code oder ihre Zugangsdaten gegen Tokens eintauscht.',
                    'INTROSPECTION_ENDPOINT' => 'Die URL des Introspection-Endpunkts, an dem eine API abfragt, ob ein übergebenes Token oder ein übergebener Schlüssel aktiv ist (RFC 7662).',
                    'USERINFO_ENDPOINT' => 'Die URL des UserInfo-Endpunkts, der auf ein Access-Token mit den Claims über den zugehörigen Nutzer antwortet.',
                    'END_SESSION_ENDPOINT' => 'Die URL des logout-Endpunkts, wohin du den Browser des Nutzers zum Abmelden schickst (RP-Initiated Logout).',
                    'ZA_ACCOUNT_ENDPOINT' => 'Die URL der Kontoseite, auf der Nutzer verwalten, wie sie sich anmelden und welche Apps sie autorisiert haben.',
                    'JWKS_URI' => 'Die URL des Schlüsselsatzes, der die öffentlichen Schlüssel zum Prüfen jeder Token-Signatur enthält.',
                    'RESPONSE_TYPES_SUPPORTED' => 'Die response_type-Werte, die dieser Aussteller unterstützt.',
                    'SUBJECT_TYPES_SUPPORTED' => 'Die Subject-Typen, die dieser Aussteller unterstützt: public, bei dem ein Nutzer in jeder App dieselbe sub hat, oder pairwise, bei dem jede App eine eigene sub sieht.',
                    'TOKEN_ENDPOINT_AUTH_METHODS_SUPPORTED' => 'Die Authentifizierungsmethoden für den Token-Endpunkt, die dieser Aussteller unterstützt.',
                    'TOKEN_ENDPOINT_AUTH_SIGNING_ALG_VALUES_SUPPORTED' => 'Die Signaturalgorithmen für client_assertion, die dieser Aussteller unterstützt.',
                    'INTROSPECTION_ENDPOINT_AUTH_METHODS_SUPPORTED' => 'Die Authentifizierungsmethoden für den Introspection-Endpunkt, die dieser Aussteller unterstützt.',
                    'GRANT_TYPES_SUPPORTED' => 'Die grant_type-Werte, die dieser Aussteller unterstützt.',
                    'CODE_CHALLENGE_METHODS_SUPPORTED' => 'Die PKCE-Code-Challenge-Methoden, die dieser Aussteller unterstützt.',
                    'PROMPT_VALUES_SUPPORTED' => 'Die prompt-Werte, die dieser Aussteller unterstützt.',
                    'SCOPES_SUPPORTED' => 'Die OpenID-Scopes, die dieser Aussteller unterstützt.',
                    'CLAIMS_SUPPORTED' => 'Die Claims, die ein ID-Token oder die UserInfo-Antwort enthalten kann.',
                    'UI_LOCALES_SUPPORTED' => 'Die Sprachen, in denen die Anmeldeseiten des Ausstellers angezeigt werden können, als Sprach-Tags.',
                    'ID_TOKEN_SIGNING_ALG_VALUES_SUPPORTED' => 'Die Algorithmen, mit denen dieser Aussteller ID-Tokens signieren kann.',
                    'CLIENT_ID_METADATA_DOCUMENT_SUPPORTED' => 'Ob eine App die HTTPS-URL ihres Client-ID-Metadatendokuments als ihre Client-ID verwenden darf, ohne sich zu registrieren.',
                    'AUTHORIZATION_RESPONSE_ISS_PARAMETER_SUPPORTED' => 'Ob der Redirect zurück von authorize neben code und state auch iss enthält (RFC 9207).',
                    'REQUEST_PARAMETER_SUPPORTED' => 'Ob authorize ein Request-Objekt im Parameter request akzeptiert (OpenID Connect Core §6.1). Bei false wird eine Anfrage, die eines sendet, mit request_not_supported abgelehnt.',
                    'REQUEST_URI_PARAMETER_SUPPORTED' => 'Ob authorize eine request_uri akzeptiert, die auf ein Request-Objekt verweist (OpenID Connect Core §6.2). Bei false wird eine Anfrage, die eine sendet, mit request_uri_not_supported abgelehnt.',
                ],
            ],
        ],
    ],
];
