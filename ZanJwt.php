<?php

declare(strict_types=1);

namespace ZanHosting\ZanJwt;

use SensitiveParameter;
use Uri\InvalidUriException;
use ZanHosting\ZanCache\_interface\ZanCache;
use ZanHosting\ZanCache\ZanCacheDetector;
use ZanHosting\ZanCrypto\_enum\Algo;
use ZanHosting\ZanCrypto\_enum\AlgoPair;
use ZanHosting\ZanCrypto\JoseEcdsa;
use ZanHosting\ZanCrypto\OpenSslUtils;
use ZanHosting\ZanCrypto\SodiumUtils;
use ZanHosting\ZanCurl\ZanCurl;
use ZanHosting\ZanJwt\_dto\JwksKey;
use ZanHosting\ZanJwt\_dto\OpenIdConfiguration;
use ZanHosting\ZanJwt\_dto\ValidateTokenResult;
use ZanHosting\ZanJwt\_enum\JwtClaim;
use ZanHosting\ZanLingo\_dto\LocalizedStringFolder;
use ZanHosting\ZanLingo\_interface\LocalizedStringPackage;
use ZanHosting\ZanLingo\definition\LocalizedStringEnumDefinition;
use ZanHosting\ZanUtils\ZanUtils;
use function array_key_exists;
use function array_map;
use function array_values;
use function count;
use function explode;
use function hash_equals;
use function in_array;
use function is_array;
use function is_int;
use function is_string;
use function sleep;
use function str_starts_with;
use function strlen;
use function substr;
use function time;

/**
 * Verifies JWTs (RFC 7519): validates claims first, then verifies the
 * signature using the issuer's published key or a caller-trusted key.
 * Discovery documents and JWKS sets are fetched as needed and cached per the
 * response TTL (defaulting to one hour). Because this instance also caches
 * them in memory for its lifetime, instantiate one per request. `nbf` and
 * `iat` allow CLOCK_LEEWAY_SECONDS of skew; `exp` is enforced strictly. Use
 * ZanJwtMinter to create tokens.
 */
final class ZanJwt implements LocalizedStringPackage
{
    /** Maximum accepted compact JWT length: 64 KiB fits large ML-DSA/composite tokens and claims while bounding decode work. */
    private const int MAX_TOKEN_BYTES = 64 * 1024;

    /**
     * Maximum accepted size for a discovery document or JWKS response.
     * 256 KiB accommodates large key sets (including post-quantum keys) while
     * bounding transfers; oversized responses are aborted mid-transfer.
     */
    private const int LONGEST_WELL_KNOWN_BYTES = 256 * 1024;

    /** Error message returned when `publicAddressesOnly` rejects an issuer URL. */
    private const string ADDRESS_NOT_PUBLIC = 'The issuer\'s address isn\'t public. If it\'s meant to be internal, pass `publicAddressesOnly: false` to `ZanJwt` or to the client that uses it.';

    /** Well-known path where OpenID Connect issuers publish metadata (Discovery §4). */
    private const string DISCOVERY_PATH = '/.well-known/openid-configuration';

    /** Clock leeway in seconds allowed on `iat` and `nbf`; `exp` stays strict. */
    public const int CLOCK_LEEWAY_SECONDS = 30;

    /** Default cache TTL in seconds when the issuer response does not specify one. */
    private const int DEFAULT_CACHE_SECONDS = 3600;

    /**
     * How long an issuer's keys aren't fetched again for a key ID they don't
     * hold. Anyone can write a token with a made-up key ID, so without this
     * each such token would cost two requests to the issuer.
     */
    private const int UNKNOWN_KEY_ID_FETCH_SECONDS = 60;

    private ZanCache $cache;

    /**
     * Request-local OpenID config docs keyed by trust mode and issuer.
     *
     * @var array<string, OpenIdConfiguration>
     */
    private array $openIdConfigurations = [];

    /**
     * Request-local JWKS maps: issuer cache identity (trust mode and
     * issuer) → kid → JwksKey.
     *
     * @var array<string, array<string, JwksKey>>
     */
    private array $pubJwksByIss = [];

    /**
     * Request-local prepared verify material: "{$issuer}\0{$kid}\0{$algoName}" →
     * material.
     *
     * @var array<string, string>
     */
    private array $materialCache = [];

    /** Package name for zanjwt's localized field descriptions (LocalizedStringEnumDefinition::packageName()). */
    public static function siteOrPackageName(): string
    {
        return LocalizedStringEnumDefinition::packageName(
            vendor: 'zanhosting',
            package: 'zanjwt',
        );
    }

    /** Returns zanjwt's text enums and words folder for a ZanLingo catalog and file store. */
    public static function textsFolder(): LocalizedStringFolder
    {
        return new LocalizedStringFolder(
            folder: __DIR__,
            namespace: __NAMESPACE__,
            wordsFolder: __DIR__
                . '/words',
        );
    }

    /**
     * True when the most recent metadata or JWKS fetch was rejected because
     * the issuer URL is not public (`publicAddressesOnly`). Check this after
     * `getOpenIdConfiguration()` or `verifyToken()` fails to distinguish a blocked
     * address from an unreachable issuer.
     */
    public private(set) bool $issuerAddressRefused = false;

    /** True when the last verification found no key set to look in. */
    private bool $keySetNotLoaded = false;

    /** Uses the provided cache, or falls back to ZanCacheDetector::detect(). */
    public function __construct(?ZanCache $cache = null)
    {
        $this->cache = $cache ?? ZanCacheDetector::detect();
    }

    /**
     * Verify a JWT: structure → claims (iss/aud/exp/nbf/iat) → signature.
     * `nbf` and `iat` allow CLOCK_LEEWAY_SECONDS of clock leeway; `exp`
     * stays strict.
     * expectedIssuer and expectedAudience are required and must match the token.
     * JWKS is loaded for the token iss after they match.
     *
     * @param string|null $token Compact JWT
     * @param string $expectedIssuer Required issuer
     * @param string|array $expectedAudience Required audience (string or list)
     * @param list<Algo|AlgoPair> $acceptedAlgos Algorithms this verifier
     *     accepts (typically the issuer's active algorithm, or two during
     *     rotation). Tokens using any other algorithm are rejected before
     *     fetching keys. Include AlgoPair only when dual signatures are
     *     accepted; an empty list rejects all tokens.
     *
     * @throws InvalidUriException
     */
    public function verifyToken(
        #[SensitiveParameter] ?string $token,
        string $expectedIssuer,
        string|array $expectedAudience,
        array $acceptedAlgos,
        bool $publicAddressesOnly = true,
    ): ValidateTokenResult {
        $this->issuerAddressRefused = false;
        $parsed = self::parse(token: $token);
        if ($parsed instanceof ValidateTokenResult) {
            return $parsed;
        }
        [
            $headerEncoded,
            $payloadEncoded,
            $signatureEncoded,
            $header,
            $payload,
            $sig,
        ] = $parsed;

        // Claim checks before JWKS (cheap reject)
        $claims = $this->checkClaims(
            header: $header,
            payload: $payload,
            expectedIssuer: $expectedIssuer,
            expectedAudience: $expectedAudience,
        );
        if (is_string(
            value: $claims,
        )) {
            return ValidateTokenResult::fail(
                errorMessage: $claims,
            );
        }
        if (!in_array(
            needle: $claims['algo'],
            haystack: $acceptedAlgos,
            strict: true,
        )) {
            return ValidateTokenResult::fail(
                errorMessage: 'The token\'s algorithm is not one this reader takes',
            );
        }

        $this->keySetNotLoaded = false;
        $pubKey = $this->getPublicKeyMaterial(
            algo: $claims['algo'],
            issuer: $claims['iss'],
            kid: $claims['kid'],
            publicAddressesOnly: $publicAddressesOnly,
        );
        if (!$pubKey) {
            return ValidateTokenResult::fail(
                errorMessage: $this->issuerAddressRefused
                    ? self::ADDRESS_NOT_PUBLIC
                    : 'Failed to get public key',
                keysNotLoaded: $this->keySetNotLoaded,
            );
        }

        $sigCheck = $this->verifySig(
            algo: $claims['algo'],
            data: "{$headerEncoded}.{$payloadEncoded}",
            sig: $sig,
            pubKey: $pubKey,
        );
        if (!$sigCheck) {
            return ValidateTokenResult::fail(
                errorMessage: 'Invalid signature',
            );
        }

        return ValidateTokenResult::success(
            header: $header,
            payload: $payload,
            signature: $signatureEncoded,
        );
    }

    /**
     * Verifies a JWT against a caller-trusted public key (such as a client's
     * registered RFC 7523 key). Requires the token algorithm to match `$algo`
     * and validates issuer, audience, and timestamps like `verifyToken()`
     * (`CLOCK_LEEWAY_SECONDS` on `nbf`/`iat`, strict `exp`). A `kid` header is
     * optional.
     *
     * @param string $publicKey Verification key material: raw 32 bytes for
     *     EdDSA, SPKI PEM for ES256/ES384/RS256/ML-DSA, or concatenated raw
     *     public keys for an AlgoPair.
     * @param bool $expiredAccepted Skips only the `now >= exp` check (`exp`
     *     must still be an integer, and `nbf` and `iat` are still enforced).
     *     Intended for an ID token sent back as a sign-out hint (OpenID
     *     Connect RP-Initiated Logout 1.0); never use this when
     *     authenticating a user.
     */
    public function verifyTokenWithKey(
        #[SensitiveParameter] ?string $token,
        string $expectedIssuer,
        string|array $expectedAudience,
        Algo|AlgoPair $algo,
        string $publicKey,
        bool $expiredAccepted = false,
    ): ValidateTokenResult {
        $parsed = self::parse(token: $token);
        if ($parsed instanceof ValidateTokenResult) {
            return $parsed;
        }
        [
            $headerEncoded,
            $payloadEncoded,
            $signatureEncoded,
            $header,
            $payload,
            $sig,
        ] = $parsed;
        $claims = $this->checkClaims(
            header: $header,
            payload: $payload,
            expectedIssuer: $expectedIssuer,
            expectedAudience: $expectedAudience,
            requireKeyId: false,
            expiredAccepted: $expiredAccepted,
        );
        if (is_string(value: $claims)) {
            return ValidateTokenResult::fail(errorMessage: $claims);
        }
        if ($claims['algo'] !== $algo) {
            return ValidateTokenResult::fail(
                errorMessage: "The token's algorithm is not its key's",
            );
        }
        $signatureMatches = $this->verifySig(
            algo: $algo,
            data: "{$headerEncoded}.{$payloadEncoded}",
            sig: $sig,
            pubKey: $publicKey,
        );
        if (!$signatureMatches) {
            return ValidateTokenResult::fail(errorMessage: 'Invalid signature');
        }
        return ValidateTokenResult::success(
            header: $header,
            payload: $payload,
            signature: $signatureEncoded,
        );
    }

    /**
     * Reads the unverified `alg` header, only to choose the key the token
     * must then be verified with. Returns null if malformed or unrecognized.
     */
    public static function untrustedAlgorithm(#[SensitiveParameter] string $token): Algo|AlgoPair|null
    {
        $parsed = self::parse(token: $token);
        $alg = $parsed instanceof ValidateTokenResult
            ? null
            : $parsed[3]['alg'] ?? null;
        return (
            Algo::tryFromJoseName(name: $alg)
                ?? AlgoPair::tryFromJoseName(name: $alg)
        );
    }

    /**
     * Reads the unverified `kid` header, only to find the key the token must
     * then be verified with. Returns null if malformed or missing.
     */
    public static function untrustedKeyId(#[SensitiveParameter] string $token): ?string
    {
        $parsed = self::parse(token: $token);
        $kid = $parsed instanceof ValidateTokenResult
            ? null
            : $parsed[3]['kid'] ?? null;
        return is_string(value: $kid) && $kid !== '' ? $kid : null;
    }

    /**
     * Reads the unverified claims, only to find the key the token must then
     * be verified with (for example, a client assertion's `iss`). Returns null
     * if malformed.
     *
     * @return array<string, mixed>|null
     */
    public static function untrustedClaims(#[SensitiveParameter] string $token): ?array
    {
        $parsed = self::parse(token: $token);
        return $parsed instanceof ValidateTokenResult ? null : $parsed[4];
    }

    /**
     * Decodes a compact JWT without verifying it, returning encoded segments,
     * decoded header/payload arrays, and raw signature bytes (or a failure result).
     *
     * @return array{string, string, string, array<string, mixed>, array<string, mixed>, string}|ValidateTokenResult
     */
    private static function parse(#[SensitiveParameter] ?string $token): array|ValidateTokenResult
    {
        if (!$token) {
            return ValidateTokenResult::fail(
                errorMessage: 'Token missing',
            );
        }
        if (strlen(string: $token) > self::MAX_TOKEN_BYTES) {
            return ValidateTokenResult::fail(
                errorMessage: 'Token exceeds maximum length',
            );
        }

        $parts = explode(
            separator: '.',
            string: $token,
        );
        if (count(value: $parts) !== 3) {
            return ValidateTokenResult::fail(
                errorMessage: 'Missing required period separated parts',
            );
        }

        [$headerEncoded, $payloadEncoded, $signatureEncoded] = $parts;

        if ($headerEncoded === '') {
            return ValidateTokenResult::fail(
                errorMessage: 'Missing header',
            );
        }
        if ($payloadEncoded === '') {
            return ValidateTokenResult::fail(
                errorMessage: 'Missing payload',
            );
        }

        $headerDecoded =
            ZanUtils::base64UrlDecode(
                data: $headerEncoded,
            );
        if ($headerDecoded === null) {
            return ValidateTokenResult::fail(
                errorMessage: 'Failed to b64 decode header',
            );
        }

        $payloadDecoded =
            ZanUtils::base64UrlDecode(
                data: $payloadEncoded,
            );
        if ($payloadDecoded === null) {
            return ValidateTokenResult::fail(
                errorMessage: 'Failed to b64 decode payload',
            );
        }

        $header = ZanUtils::decodeJsonArray(json: $headerDecoded);
        if ($header === null || $header === []) {
            return ValidateTokenResult::fail(
                errorMessage: 'Failed to JSON decode header',
            );
        }

        $payload = ZanUtils::decodeJsonArray(json: $payloadDecoded);
        if ($payload === null || $payload === []) {
            return ValidateTokenResult::fail(
                errorMessage: 'Failed to JSON decode payload',
            );
        }

        $sig =
            ZanUtils::base64UrlDecode(
                data: $signatureEncoded,
            );
        // The signature's own text isn't signed, so only its one spelling counts (RFC 7515 §2): no padding, spaces or leftover bits.
        if ($sig === null || ZanUtils::base64UrlEncode(data: $sig) !== $signatureEncoded) {
            return ValidateTokenResult::fail(
                errorMessage: 'Failed to b64 decode signature',
            );
        }

        return [
            $headerEncoded,
            $payloadEncoded,
            $signatureEncoded,
            $header,
            $payload,
            $sig,
        ];
    }

    /**
     * Claim policy: required fields → iss → aud → exp (strict) → nbf →
     * iat (`nbf` and `iat` allow CLOCK_LEEWAY_SECONDS of clock leeway).
     *
     * @return array{algo: Algo|AlgoPair, kid: string, iss: string}|string Error message
     */
    private function checkClaims(
        array $header,
        array $payload,
        string $expectedIssuer,
        string|array $expectedAudience,
        ?int $now = null,
        bool $requireKeyId = true,
        bool $expiredAccepted = false,
    ): array|string {
        $now ??= time();

        $algKey = 'alg';
        $kidKey = 'kid';
        $issKey = JwtClaim::ISS->value;
        $audKey = JwtClaim::AUD->value;
        $expKey = JwtClaim::EXP->value;

        // RFC 7515 §4.1.11: a token naming a header extension its reader doesn't understand must be refused, and none is understood here.
        if (array_key_exists(key: 'crit', array: $header)) {
            return 'Header: crit names an extension this reader does not support';
        }
        $alg = $header[$algKey] ?? null;
        if (!is_string(value: $alg)) {
            return 'Header: alg must be a string';
        }
        $kid = $header[$kidKey] ?? null;
        if ($requireKeyId && !is_string(value: $kid)) {
            return 'Header: kid must be a string';
        }
        $kid = is_string(value: $kid) ? $kid : '';

        $issuer = $payload[$issKey] ?? null;
        if (!is_string(value: $issuer)) {
            return 'Payload: iss must be a string';
        }
        if (!isset($payload[$audKey])) {
            return 'Payload: aud is required';
        }
        $exp = $payload[$expKey] ?? null;
        if (!is_int(value: $exp)) {
            return 'Payload: exp must be an integer';
        }

        $algo = Algo::tryFromJoseName(name: $alg)
            ?? AlgoPair::tryFromJoseName(name: $alg);
        if (!$algo) {
            return 'Unsupported JWT algorithm';
        }

        if (!hash_equals(
            known_string: $issuer,
            user_string: $expectedIssuer,
        )) {
            return 'Issuer mismatch';
        }

        // aud — success if any expected audience is present in the claim list
        $audClaim = $payload[$audKey];
        $claimAuds =
            self::normalizeAudienceList(
                aud: $audClaim,
            );
        if ($claimAuds === null) {
            return 'Invalid audience claim';
        }
        $expectedAuds =
            self::normalizeAudienceList(
                aud: $expectedAudience,
            );
        if ($expectedAuds === null || $expectedAuds === []) {
            return 'Invalid expected audience';
        }
        if (!self::audienceMatches(
            claimAuds: $claimAuds,
            expectedAuds: $expectedAuds,
        )) {
            return 'Audience mismatch';
        }

        // exp — reject if now >= exp (token dies at the exp second). No leeway.
        if (!$expiredAccepted && $now >= $exp) {
            return 'Token has expired';
        }

        // nbf — if present: reject if now + leeway < nbf.
        $notBefore = $payload[JwtClaim::NBF->value] ?? null;
        if ($notBefore !== null) {
            if (!is_int(
                value: $notBefore,
            )) {
                return 'Invalid nbf claim';
            }
            if ($now + self::CLOCK_LEEWAY_SECONDS < $notBefore) {
                return 'Token not valid yet (nbf)';
            }
        }

        // iat — if present: reject if iat > now + leeway (future issue).
        $issuedAt = $payload[JwtClaim::IAT->value] ?? null;
        if ($issuedAt !== null) {
            if (!is_int(
                value: $issuedAt,
            )) {
                return 'Invalid iat claim';
            }
            if ($issuedAt > $now + self::CLOCK_LEEWAY_SECONDS) {
                return 'Token issued in the future (iat)';
            }
        }

        return [
            'algo' => $algo,
            'kid' => $kid,
            'iss' => $issuer,
        ];
    }

    /**
     * @return list<string>|null Null when the claim is not a string or list of
     *     strings
     */
    private static function normalizeAudienceList(mixed $aud): ?array
    {
        if (is_string(
            value: $aud,
        )) {
            return [$aud];
        }

        if (!is_array(
            value: $aud,
        )) {
            return null;
        }

        $out = [];
        foreach ($aud as $item) {
            if (!is_string(
                value: $item,
            )) {
                return null;
            }
            $out[] = $item;
        }

        return $out;
    }

    /**
     * @param list<string> $claimAuds
     * @param list<string> $expectedAuds
     */
    private static function audienceMatches(
        array $claimAuds,
        array $expectedAuds,
    ): bool {
        foreach ($expectedAuds as $expected) {
            foreach ($claimAuds as $claim) {
                if (hash_equals(
                    known_string: $expected,
                    user_string: $claim,
                )) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Resolve public key material for signature verification.
     * EdDSA → raw public bytes; ES256/ES384/RS256/ML-DSA → SPKI PEM; a pair →
     * its raw public keys one after the other.
     */
    private function getPublicKeyMaterial(
        Algo|AlgoPair $algo,
        string $issuer,
        string $kid,
        bool $publicAddressesOnly,
    ): ?string {
        $issuerCacheIdentity = self::issuerCacheIdentity(
            issuer: $issuer,
            publicAddressesOnly: $publicAddressesOnly,
        );
        $cacheKey = "{$issuerCacheIdentity}\0{$kid}\0{$algo->name}";
        if (isset($this->materialCache[$cacheKey])) {
            return $this->materialCache[$cacheKey];
        }

        $jwks = $this->getPubJwks(
            issuer: $issuer,
            publicAddressesOnly: $publicAddressesOnly,
        );
        if (!$jwks) {
            $this->keySetNotLoaded = true;
            return null;
        }

        $key = $jwks[$kid] ?? null;
        if (!$key) {
            // The issuer may have changed its keys: one worker fetches them again, and the others read what it cached.
            $fetchesAgain = $this->cache->add(
                key: "ZanJwt:v1:UnknownKeyIdFetch:$issuerCacheIdentity",
                value: true,
                ttl: self::UNKNOWN_KEY_ID_FETCH_SECONDS,
            );
            unset($this->pubJwksByIss[$issuerCacheIdentity]);
            $jwks = $this->getPubJwks(
                issuer: $issuer,
                publicAddressesOnly: $publicAddressesOnly,
                checkCache: !$fetchesAgain,
            );
            if (!$jwks) {
                $this->keySetNotLoaded = true;
                return null;
            }
            $key = $jwks[$kid] ?? null;
            if (!$key) {
                return null;
            }
        }

        if (!$key->fits(algo: $algo)) {
            return null;
        }

        $material = JwtCrypto::jwkToVerifyMaterial(
            algo: $algo,
            key: $key,
        );
        if ($material === null) {
            return null;
        }

        $this->materialCache[$cacheKey] = $material;
        return $material;
    }

    /**
     * @return array<string,JwksKey>|null
     * @throws InvalidUriException
     */
    private function getPubJwks(
        string $issuer,
        bool $publicAddressesOnly,
        bool $checkCache = true,
    ): ?array {
        $issuerCacheIdentity = self::issuerCacheIdentity(
            issuer: $issuer,
            publicAddressesOnly: $publicAddressesOnly,
        );
        // v4: the cache keeps each key as a plain array (JwksKey::toArray()), which every cache can hold; a v3 entry holds objects.
        $cacheKey = "ZanJwt:v4:Jwks:$issuerCacheIdentity";

        if ($checkCache) {
            if (isset($this->pubJwksByIss[$issuerCacheIdentity])) {
                return $this->pubJwksByIss[$issuerCacheIdentity];
            }
            if ($this->checkJwksCache(
                issuerCacheIdentity: $issuerCacheIdentity,
                cacheKey: $cacheKey,
            )) {
                return $this->pubJwksByIss[$issuerCacheIdentity];
            }
        }

        $oidDoc = $this->getOpenIdConfiguration(
            issuer: $issuer,
            checkCache: $checkCache,
            publicAddressesOnly: $publicAddressesOnly,
        );
        if (!isset($oidDoc->jwks_uri)) {
            return null;
        }

        $response = $this->fetchWellKnown(
            url: $oidDoc->jwks_uri,
            publicAddressesOnly: $publicAddressesOnly,
        );
        if ($response === null) {
            return null;
        }

        [$expSeconds, $doc] = $response;

        $keys = $doc['keys'] ?? [];

        if (
            !is_array(
                value: $keys,
            )
            || $keys === []
        ) {
            return null;
        }

        $pubJwks = [];
        foreach ($keys as $key) {
            $jwksKey = JwksKey::fromJson(key: $key);
            if ($jwksKey !== null) {
                $pubJwks[$jwksKey->kid] = $jwksKey;
            }
        }

        if (empty($pubJwks)) {
            return null;
        }

        $this->cache->set(
            key: $cacheKey,
            value: array_values(
                array: array_map(
                    callback: static fn(JwksKey $key): array => $key->toArray(),
                    array: $pubJwks,
                ),
            ),
            ttl: $expSeconds,
        );

        // Fresh JWKS may change material for a kid
        $this->clearMaterialForIssuer(
            issuerCacheIdentity: $issuerCacheIdentity,
        );
        $this->pubJwksByIss[$issuerCacheIdentity] = $pubJwks;
        return $this->pubJwksByIss[$issuerCacheIdentity];
    }

    private function checkJwksCache(
        string $issuerCacheIdentity,
        string $cacheKey,
    ): bool {
        $kept = $this->cache->get(key: $cacheKey);
        if (!is_array(value: $kept)) {
            return false;
        }
        $pubJwks = [];
        foreach ($kept as $key) {
            $jwksKey = JwksKey::fromJson(key: $key);
            if ($jwksKey !== null) {
                $pubJwks[$jwksKey->kid] = $jwksKey;
            }
        }
        if ($pubJwks === []) {
            return false;
        }
        $this->pubJwksByIss[$issuerCacheIdentity] = $pubJwks;
        return true;
    }

    public function getOpenIdConfiguration(
        string $issuer,
        bool $checkCache = true,
        bool $publicAddressesOnly = true,
    ): ?OpenIdConfiguration {
        $issuerCacheIdentity = self::issuerCacheIdentity(
            issuer: $issuer,
            publicAddressesOnly: $publicAddressesOnly,
        );
        // v4: the document gained ui_locales_supported, which a v3 entry lacks. v5: the cache keeps the document as a plain array (toArray()), which every cache can hold; a v4 entry holds an object.
        $cacheKey = "ZanJwt:v5:OpenIdConfiguration:$issuerCacheIdentity";

        if ($checkCache) {
            if (isset($this->openIdConfigurations[$issuerCacheIdentity])) {
                return $this->openIdConfigurations[$issuerCacheIdentity];
            }
            if ($this->checkOpenIdCache(
                issuerCacheIdentity: $issuerCacheIdentity,
                cacheKey: $cacheKey,
            )) {
                return $this->openIdConfigurations[$issuerCacheIdentity];
            }
        }

        $configUrl = ZanUtils::buildUri(
            baseUri: $issuer,
            extraPath: self::DISCOVERY_PATH,
        );

        $response = $this->fetchWellKnown(
            url: $configUrl,
            publicAddressesOnly: $publicAddressesOnly,
        );
        if ($response === null) {
            return null;
        }

        [$expSeconds, $doc] = $response;

        $dto = OpenIdConfiguration::fromJson(document: $doc);
        $this->cache->set(
            key: $cacheKey,
            value: $dto->toArray(),
            ttl: $expSeconds,
        );
        $this->openIdConfigurations[$issuerCacheIdentity] = $dto;
        return $this->openIdConfigurations[$issuerCacheIdentity];
    }

    private function checkOpenIdCache(
        string $issuerCacheIdentity,
        string $cacheKey,
    ): bool {
        $kept = $this->cache->get(key: $cacheKey);
        if (!is_array(value: $kept)) {
            return false;
        }
        $this->openIdConfigurations[$issuerCacheIdentity] =
            OpenIdConfiguration::fromJson(
                document: $kept,
            );
        return true;
    }

    /**
     * @return array{0: int, 1: array}|null [ttl seconds, decoded JSON doc]
     */
    private function fetchWellKnown(
        string $url,
        bool $publicAddressesOnly,
    ): ?array {
        $curl = new ZanCurl(cache: $this->cache);
        $this->issuerAddressRefused = false;

        for ($i = 0; $i < 3; $i++) {
            $response = $curl->sendRequest(
                url: $url,
                maxReturnBytes: self::LONGEST_WELL_KNOWN_BYTES,
                publicAddressesOnly: $publicAddressesOnly,
            );
            if ($response->destinationRefused) {
                // Not a network fault: no retry, and the caller can say why.
                $this->issuerAddressRefused = true;
                return null;
            }
            if ($response->isError()) {
                sleep(
                    seconds: 1,
                );
                continue;
            }
            if ($response->httpStatusCode !== 200) {
                return null;
            }

            $doc = ZanUtils::decodeJsonArray(json: $response->body);
            if ($doc === null || $doc === []) {
                return null;
            }

            $seconds = $response->maxAgeSeconds();
            return [
                $seconds === 0 ? self::DEFAULT_CACHE_SECONDS : $seconds,
                $doc,
            ];
        }

        return null;
    }

    private static function issuerCacheIdentity(
        string $issuer,
        bool $publicAddressesOnly,
    ): string {
        return ($publicAddressesOnly ? 'public:' : 'standard:') . $issuer;
    }

    private function clearMaterialForIssuer(
        string $issuerCacheIdentity,
    ): void {
        $prefix = "{$issuerCacheIdentity}\0";
        foreach ($this->materialCache as $key => $_) {
            if (str_starts_with(
                haystack: $key,
                needle: $prefix,
            )) {
                unset($this->materialCache[$key]);
            }
        }
    }

    private function verifySig(
        Algo|AlgoPair $algo,
        string $data,
        string $sig,
        string $pubKey,
    ): bool {
        if ($algo instanceof AlgoPair) {
            return $this->verifyPair(
                pair: $algo,
                data: $data,
                sig: $sig,
                pubKey: $pubKey,
            );
        }
        return match ($algo) {
            Algo::EdDSA => SodiumUtils::verifyDetached(
                signature: $sig,
                message: $data,
                publicKey: $pubKey,
            ),
            // A JOSE ECDSA signature is R and S at the curve's length each (RFC 7518 §3.4); any other length is refused before OpenSSL reads it.
            Algo::ES256, Algo::ES384 => strlen(string: $sig)
            === $algo->joseEcdsaSignatureLength()
                && OpenSslUtils::verifyData(
                    data: $data,
                    signature: JoseEcdsa::joseToDer(
                        raw: $sig,
                    ),
                    publicKey: $pubKey,
                    algo: $algo,
                ),
            Algo::RS256, Algo::ML_DSA_44, Algo::ML_DSA_65, Algo::ML_DSA_87 => OpenSslUtils::verifyData(
                data: $data,
                signature: $sig,
                publicKey: $pubKey,
                algo: $algo,
            ),
        };
    }

    /**
     * Whether both signatures of a pair check, each with its own key:
     * the signature and the key are each the first part followed by the
     * second, at the pair's fixed lengths. The cheaper second (Ed25519)
     * is checked first.
     */
    private function verifyPair(
        AlgoPair $pair,
        string $data,
        string $sig,
        string $pubKey,
    ): bool {
        $firstSignatureLength = $pair->firstSignatureLength();
        $firstKeyLength = $pair->firstPublicKeyLength();
        $wellFormed =
            strlen(string: $sig)
                === $firstSignatureLength + $pair->secondSignatureLength()
            && strlen(string: $pubKey)
                === $firstKeyLength + $pair->secondPublicKeyLength();
        if (!$wellFormed) {
            return false;
        }
        $secondKey = JwtCrypto::rawToVerifyMaterial(
            algo: $pair->second(),
            publicKey: substr(string: $pubKey, offset: $firstKeyLength),
        );
        $firstKey = JwtCrypto::rawToVerifyMaterial(
            algo: $pair->first(),
            publicKey: substr(
                string: $pubKey,
                offset: 0,
                length: $firstKeyLength,
            ),
        );
        return (
            $secondKey !== null
                && $firstKey !== null
                && $this->verifySig(
                    algo: $pair->second(),
                    data: $data,
                    sig: substr(string: $sig, offset: $firstSignatureLength),
                    pubKey: $secondKey,
                )
                && $this->verifySig(
                    algo: $pair->first(),
                    data: $data,
                    sig: substr(
                        string: $sig,
                        offset: 0,
                        length: $firstSignatureLength,
                    ),
                    pubKey: $firstKey,
                )
        );
    }
}
