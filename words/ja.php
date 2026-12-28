<?php

// zanhosting.zanjwt's words in ja, generated: never edited by hand. By site or package name,
// enum name, kind, form and case name. Kinds: 1 text, 2 label, 3 help, 4 description.
// Forms (Unicode CLDR plural categories): 1 zero, 2 one, 3 two, 4 few,
// 5 many, 6 other.

declare(strict_types=1);

return [
    'zanhosting.zanjwt' => [
        'JwksKeyField' => [
            4 => [
                6 => [
                    'KID' => 'キーの ID です。トークンのヘッダーでは kid として指定されます。',
                    'KTY' => 'キータイプです。OKP（Ed25519）、EC（P-256）、RSA、または AKP（ML-DSA）のいずれかです。',
                    'ALG' => 'このキーが署名に使用するアルゴリズムです。EdDSA、ES256、RS256、ML-DSA-44、ML-DSA-65、または ML-DSA-87 のいずれかです。',
                    'USE' => 'このキーは署名に使用されるため、常に sig です。',
                    'CRV' => 'OKP キーまたは EC キーの曲線です。Ed25519 または P-256 のいずれかです。',
                    'X' => 'OKP キーの公開鍵、または EC キーの x 座標を base64url エンコードした値です。',
                    'Y' => 'EC キーの y 座標を base64url エンコードした値です。',
                    'N' => 'RSA キーのモジュラスを base64url エンコードした値です。',
                    'E' => 'RSA キーの指数を base64url エンコードした値です。',
                    'PUB' => 'AKP（ML-DSA）キーの公開鍵を base64url エンコードした値です。',
                ],
            ],
        ],
        'OpenIdConfigurationField' => [
            4 => [
                6 => [
                    'ISSUER' => '発行者です。すべてのトークンとすべての認可レスポンスに iss として含まれます。ディスカバリーに使用した発行者 URL と一致することを確認してください。',
                    'AUTHORIZATION_ENDPOINT' => 'authorize エンドポイントの URL です。サインインのため、ユーザーのブラウザをこの URL へ遷移させます。',
                    'TOKEN_ENDPOINT' => 'トークンエンドポイントの URL です。アプリはこのエンドポイントで、コードまたは自身の認証情報をトークンと交換します。',
                    'INTROSPECTION_ENDPOINT' => 'イントロスペクションエンドポイントの URL です。API はこのエンドポイントに、受け取ったトークンまたはキーが有効かどうかを問い合わせます（RFC 7662）。',
                    'USERINFO_ENDPOINT' => 'UserInfo エンドポイントの URL です。アクセストークンに対して、そのユーザーのクレームを返します。',
                    'END_SESSION_ENDPOINT' => 'ログアウトエンドポイントの URL です。サインアウトのため、ユーザーのブラウザをこの URL へ遷移させます（RP-Initiated Logout）。',
                    'ZA_ACCOUNT_ENDPOINT' => 'アカウントページの URL です。ユーザーはこのページで、サインイン方法や認可済みのアプリを管理します。',
                    'JWKS_URI' => 'キーセットの URL です。このキーセットは、すべてのトークンの署名を検証するための公開鍵を保持しています。',
                    'RESPONSE_TYPES_SUPPORTED' => 'この発行者がサポートする response_type の値です。',
                    'SUBJECT_TYPES_SUPPORTED' => 'この発行者がサポートするサブジェクトタイプです。public（ユーザーがすべてのアプリで同じ 1 つの sub を持つ）、または pairwise（各アプリがそれぞれ独自の sub を受け取る）です。',
                    'TOKEN_ENDPOINT_AUTH_METHODS_SUPPORTED' => 'この発行者がサポートするトークンエンドポイントの認証方式です。',
                    'TOKEN_ENDPOINT_AUTH_SIGNING_ALG_VALUES_SUPPORTED' => 'この発行者がサポートする client_assertion の署名アルゴリズムです。',
                    'INTROSPECTION_ENDPOINT_AUTH_METHODS_SUPPORTED' => 'この発行者がサポートするイントロスペクションエンドポイントの認証方式です。',
                    'GRANT_TYPES_SUPPORTED' => 'この発行者がサポートする grant_type の値です。',
                    'CODE_CHALLENGE_METHODS_SUPPORTED' => 'この発行者がサポートする PKCE のコードチャレンジ方式です。',
                    'PROMPT_VALUES_SUPPORTED' => 'この発行者がサポートする prompt の値です。',
                    'SCOPES_SUPPORTED' => 'この発行者がサポートする OpenID スコープです。',
                    'CLAIMS_SUPPORTED' => 'ID トークンまたは UserInfo レスポンスに含まれる可能性があるクレームです。',
                    'UI_LOCALES_SUPPORTED' => '発行者のサインインページを表示できる言語で、言語タグで示します。',
                    'ID_TOKEN_SIGNING_ALG_VALUES_SUPPORTED' => 'この発行者が ID トークンへの署名に使用する可能性があるアルゴリズムです。',
                    'CLIENT_ID_METADATA_DOCUMENT_SUPPORTED' => 'アプリが登録せずに、自身のクライアント ID メタデータドキュメントの HTTPS URL をクライアント ID として使用できるかどうかを示します。',
                    'AUTHORIZATION_RESPONSE_ISS_PARAMETER_SUPPORTED' => 'authorize から戻る際のリダイレクトに、code および state とともに iss が含まれるかどうかを示します（RFC 9207）。',
                    'REQUEST_PARAMETER_SUPPORTED' => 'authorize が request パラメータ内のリクエストオブジェクトを受け付けるかどうかです（OpenID Connect Core §6.1）。false の場合、これを送信するリクエストは request_not_supported で拒否されます。',
                    'REQUEST_URI_PARAMETER_SUPPORTED' => 'authorize がリクエストオブジェクトを指す request_uri を受け付けるかどうかです（OpenID Connect Core §6.2）。false の場合、これを送信するリクエストは request_uri_not_supported で拒否されます。',
                ],
            ],
        ],
    ],
];
