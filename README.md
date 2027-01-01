# zanjwt

`zanjwt` is a PHP library for minting and verifying JSON Web Tokens (JWTs) and for fetching OpenID Connect discovery documents and JWKS key sets. Use it in PHP services and applications that issue signed tokens or verify tokens from an OpenID Connect provider, including services adopting post-quantum signatures. It supports `EdDSA`, `ES256`, `ES384`, `RS256`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, and the composite `AlgoPair::ML_DSA_87_ED25519`.

## Installation

```sh
composer require zanhosting/zanjwt
```

ZanHosting's PHP libraries are released together under one version number, and libraries that use each other must have the same version. Update them all at once, because Composer can leave a library unchanged when you name only that one:

```sh
composer update "zanhosting/*"
```

Versions follow [Calendar Versioning](https://calver.org) as year, month, and count: `2026.12.0` is the first version of December 2026. Code that works with one version keeps working with every later version of the same year, unless a security fix makes a change unavoidable. Anything marked `@internal` can change in any version.

Requires PHP 8.5 or newer with the extensions `ctype`, `curl`, `filter`, `hash`, `json`, `mbstring`, `openssl`, and `sodium`.

## Usage

### Verifying a JWT using OpenID Connect discovery and JWKS

```php
use ZanHosting\ZanCrypto\_enum\Algo;
use ZanHosting\ZanJwt\ZanJwt;

$jwt = new ZanJwt();
$result = $jwt->verifyToken(
    token: $compactToken,
    expectedIssuer: 'https://issuer.example',
    expectedAudience: 'my-client-id',
    acceptedAlgos: [Algo::EdDSA, Algo::ES256],
);

if ($result->isValid()) {
    $claims = $result->payload;
} else {
    $reason = $result->errorMessage;
}
```

`verifyToken()` fetches the issuer's discovery document and signing keys from `expectedIssuer`. By default (`publicAddressesOnly: true`), it connects only to public destinations: HTTPS on port 443, resolved by DNS name rather than an IP literal, with no proxy. Redirects are never followed, regardless of this setting. This default protects your service when the issuer URL comes from untrusted or user-supplied input. **If you need to verify tokens from an internal issuer, such as your own server on a private network, explicitly pass `publicAddressesOnly: false`:**

```php
$result = $jwt->verifyToken(
    token: $compactToken,
    expectedIssuer: 'https://sso.internal.example',
    expectedAudience: 'my-client-id',
    acceptedAlgos: [Algo::EdDSA, Algo::ES256],
    publicAddressesOnly: false,
);
```

If the issuer's address isn't public, `verifyToken()` stops immediately without retrying and returns the error message: "The issuer's address isn't public. If it's meant to be internal, pass `publicAddressesOnly: false` to `ZanJwt` or to the client that uses it."

When a token names a key ID the issuer's cached keys don't hold, `verifyToken()` fetches them again, at most once a minute for each issuer. A key the issuer adds is therefore recognized within a minute.

A token with a `crit` header is always rejected, because `zanjwt` supports no header extensions ([RFC 7515, section 4.1.11](https://www.rfc-editor.org/rfc/rfc7515#section-4.1.11)).

### Verifying a JWT with a known public key

```php
use ZanHosting\ZanCrypto\_enum\Algo;
use ZanHosting\ZanJwt\ZanJwt;

$jwt = new ZanJwt();
$result = $jwt->verifyTokenWithKey(
    token: $compactToken,
    expectedIssuer: 'https://issuer.example',
    expectedAudience: 'my-client-id',
    algo: Algo::EdDSA,
    publicKey: $rawEd25519PublicKey,
);
```

**Key formats:** For `Algo::EdDSA`, pass libsodium's raw 32-byte public key, and use libsodium's 64-byte secret key as the signing key's `secret` (shown below). A 32-byte seed is rejected with a `SodiumException` ("An Ed25519 secret key is 64 bytes"). You can generate both keys with libsodium:

```php
$pair = sodium_crypto_sign_keypair();
$ed25519SecretKeyBytes = sodium_crypto_sign_secretkey($pair); // 64 bytes
$rawEd25519PublicKey = sodium_crypto_sign_publickey($pair);   // 32 bytes
```

For `ES256`, `ES384`, and `RS256`, pass the public key as an SPKI PEM string (`-----BEGIN PUBLIC KEY-----`, as returned by `openssl_pkey_get_details()['key']`). For signing, pass the PKCS#8 private key as raw DER bytes (the base64-decoded body of a `-----BEGIN PRIVATE KEY-----` PEM block).

### Minting a JWT with a local signing key

```php
use ZanHosting\ZanCrypto\_enum\Algo;
use ZanHosting\ZanJwt\ZanJwtMinter;
use ZanHosting\ZanJwt\_dto\SigningKey;

$key = new SigningKey(
    algo: Algo::EdDSA,
    keyId: 'key-2026-01',
    secret: $ed25519SecretKeyBytes,
);

$token = ZanJwtMinter::mintToken(
    signingKey: $key,
    claims: [
        'iss' => 'https://issuer.example',
        'sub' => 'user-123',
        'aud' => 'my-client-id',
    ],
    lifetimeSeconds: 300,
    type: 'at+jwt', // RFC 9068 access token type (defaults to 'JWT')
);
```

The `keyId` on `SigningKey` is written to the token's `kid` header so verifiers can locate the matching public key.

## Main components

- `ZanJwt`: Verifies compact JWTs against an OpenID Connect issuer's JWKS (`verifyToken()`) or a caller-supplied public key (`verifyTokenWithKey()`), fetches and caches discovery documents (`getOpenIdConfiguration()`), and provides unverified inspection helpers (`untrustedAlgorithm()`, `untrustedClaims()`, and `untrustedKeyId()`). Pass `expiredAccepted: true` to `verifyTokenWithKey()` to skip only the `exp` check, for verifying an ID token sent back as a sign-out hint (OpenID Connect RP-Initiated Logout 1.0). Never use it when authenticating a user.
- `ZanJwtMinter`: Mints and signs compact JWTs using either a local `SigningKey` (`mintToken()`) or an external `StatementSigner` or `FallbackStatementSigner` (`mintTokenWith()` and `signToken()`).
- `JwtCrypto`: Converts JWK entries and raw public keys into verification keys and formats public keys for JWK publication.
- `_dto\JwksKey`, `_dto\OpenIdConfiguration`, `_dto\SigningKey`, and `_dto\ValidateTokenResult`: Value objects representing JWKS keys, discovery metadata, signing keys, and verification results.
- `_enum\JwtClaim` and `_enum\OpenIdConfigurationField`: Enums for JWT claims and OpenID Connect configuration fields.
- `_interface\StatementSigner` and `_interface\FallbackStatementSigner`: Interfaces for delegating signing to an external signer.

## Security, contributing, and license

- **Security:** To report a vulnerability privately, follow the instructions in [SECURITY.md](SECURITY.md).
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.
- **License:** Licensed under the [Apache License 2.0](LICENSE).
