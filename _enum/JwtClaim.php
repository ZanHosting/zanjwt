<?php

declare(strict_types=1);

namespace ZanHosting\ZanJwt\_enum;

/**
 * JWT claim names read or written by these packages, following the IANA JWT
 * Claims registry: registered claims (RFC 7519 §4.1), OpenID Connect claims
 * (Core §2, §5.1, Front-Channel Logout §3), OAuth access token claims
 * (RFC 8693 §4, RFC 9068 §2.2), and `amr` values from RFC 8176.
 */
enum JwtClaim: string
{
    case ISS = 'iss';
    case SUB = 'sub';
    case AUD = 'aud';
    case EXP = 'exp';
    case NBF = 'nbf';
    case IAT = 'iat';
    case JTI = 'jti';

    case AUTH_TIME = 'auth_time';
    case AMR = 'amr';
    case NONCE = 'nonce';
    case AZP = 'azp';
    case AT_HASH = 'at_hash';
    case SID = 'sid';
    case PREFERRED_USERNAME = 'preferred_username';
    case GIVEN_NAME = 'given_name';
    case FAMILY_NAME = 'family_name';
    case EMAIL = 'email';
    case EMAIL_VERIFIED = 'email_verified';
    case LOCALE = 'locale';
    case ZONEINFO = 'zoneinfo';

    case CLIENT_ID = 'client_id';
    case SCOPE = 'scope';
    case ROLES = 'roles';
    case ENTITLEMENTS = 'entitlements';

    /** Microsoft Entra ID directory (tenant) ID, object ID, and built-in directory role template IDs. */
    case TID = 'tid';
    case OID = 'oid';
    case WIDS = 'wids';
    /** Microsoft Entra ID authenticating identity provider when different from the issuer (for guest accounts). */
    case IDP = 'idp';
    /** Microsoft Entra ID optional account status: 0 for directory member, 1 for guest. */
    case ACCT = 'acct';
}
