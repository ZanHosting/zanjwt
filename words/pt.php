<?php

// zanhosting.zanjwt's words in pt, generated: never edited by hand. By site or package name,
// enum name, kind, form and case name. Kinds: 1 text, 2 label, 3 help, 4 description.
// Forms (Unicode CLDR plural categories): 1 zero, 2 one, 3 two, 4 few,
// 5 many, 6 other.

declare(strict_types=1);

return [
    'zanhosting.zanjwt' => [
        'JwksKeyField' => [
            4 => [
                6 => [
                    'KID' => 'O ID da chave, que o cabeçalho de um token informa como kid.',
                    'KTY' => 'O tipo da chave: OKP (Ed25519), EC (P-256), RSA ou AKP (ML-DSA).',
                    'ALG' => 'O algoritmo que a chave usa para assinar: EdDSA, ES256, RS256, ML-DSA-44, ML-DSA-65 ou ML-DSA-87.',
                    'USE' => 'Sempre sig, porque a chave é usada para assinatura.',
                    'CRV' => 'A curva de uma chave OKP ou EC: Ed25519 ou P-256.',
                    'X' => 'A chave pública de uma chave OKP, ou a coordenada x de uma chave EC, codificada em base64url.',
                    'Y' => 'A coordenada y de uma chave EC, codificada em base64url.',
                    'N' => 'O módulo de uma chave RSA, codificado em base64url.',
                    'E' => 'O expoente de uma chave RSA, codificado em base64url.',
                    'PUB' => 'A chave pública de uma chave AKP (ML-DSA), codificada em base64url.',
                ],
            ],
        ],
        'OpenIdConfigurationField' => [
            4 => [
                6 => [
                    'ISSUER' => 'O emissor. Todo token o traz como iss, assim como toda resposta de autorização. Verifique se ele corresponde à URL do emissor que você usou para a descoberta.',
                    'AUTHORIZATION_ENDPOINT' => 'A URL do endpoint authorize, para onde você envia o navegador do usuário para entrar.',
                    'TOKEN_ENDPOINT' => 'A URL do endpoint de token, onde um app troca um código ou suas credenciais por tokens.',
                    'INTROSPECTION_ENDPOINT' => 'A URL do endpoint de introspecção, onde uma API pergunta se um token ou chave que recebeu está ativo (RFC 7662).',
                    'USERINFO_ENDPOINT' => 'A URL do endpoint UserInfo, que responde a um access token com as claims sobre o usuário dele.',
                    'END_SESSION_ENDPOINT' => 'A URL do endpoint de logout, para onde você envia o navegador do usuário para sair (RP-Initiated Logout).',
                    'ZA_ACCOUNT_ENDPOINT' => 'A URL da página da conta, onde os usuários gerenciam como entram e os apps que autorizaram.',
                    'JWKS_URI' => 'A URL do conjunto de chaves, que guarda as chaves públicas para verificar a assinatura de cada token.',
                    'RESPONSE_TYPES_SUPPORTED' => 'Os valores de response_type suportados por este emissor.',
                    'SUBJECT_TYPES_SUPPORTED' => 'Os tipos de subject suportados por este emissor: public, em que um usuário tem um único sub em todos os apps, ou pairwise, em que cada app vê um sub próprio.',
                    'TOKEN_ENDPOINT_AUTH_METHODS_SUPPORTED' => 'Os métodos de autenticação do endpoint de token suportados por este emissor.',
                    'TOKEN_ENDPOINT_AUTH_SIGNING_ALG_VALUES_SUPPORTED' => 'Os algoritmos de assinatura de client_assertion suportados por este emissor.',
                    'INTROSPECTION_ENDPOINT_AUTH_METHODS_SUPPORTED' => 'Os métodos de autenticação do endpoint de introspecção que este emissor suporta.',
                    'GRANT_TYPES_SUPPORTED' => 'Os valores de grant_type suportados por este emissor.',
                    'CODE_CHALLENGE_METHODS_SUPPORTED' => 'Os métodos de code challenge do PKCE suportados por este emissor.',
                    'PROMPT_VALUES_SUPPORTED' => 'Os valores de prompt suportados por este emissor.',
                    'SCOPES_SUPPORTED' => 'Os escopos OpenID suportados por este emissor.',
                    'CLAIMS_SUPPORTED' => 'As claims que um token de ID ou a resposta do UserInfo podem conter.',
                    'UI_LOCALES_SUPPORTED' => 'Os idiomas em que as páginas de login do emissor podem ser mostradas, como tags de idioma.',
                    'ID_TOKEN_SIGNING_ALG_VALUES_SUPPORTED' => 'Os algoritmos com os quais este emissor pode assinar tokens de ID.',
                    'CLIENT_ID_METADATA_DOCUMENT_SUPPORTED' => 'Indica se um app pode usar a URL HTTPS do seu documento de metadados de client ID como seu client ID, sem se registrar.',
                    'AUTHORIZATION_RESPONSE_ISS_PARAMETER_SUPPORTED' => 'Indica se o redirecionamento de volta de authorize inclui iss junto com code e state (RFC 9207).',
                    'REQUEST_PARAMETER_SUPPORTED' => 'Se authorize aceita um objeto de requisição no parâmetro request (OpenID Connect Core §6.1). Se false, uma requisição que enviar um será recusada com request_not_supported.',
                    'REQUEST_URI_PARAMETER_SUPPORTED' => 'Se authorize aceita uma request_uri que aponta para um objeto de requisição (OpenID Connect Core §6.2). Se false, uma requisição que enviar uma será recusada com request_uri_not_supported.',
                ],
            ],
        ],
    ],
];
