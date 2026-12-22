<?php

declare(strict_types=1);

namespace ZanHosting\ZanJwt\_enum;

/**
 * The JWT claim names these packages write or read, as the IANA JSON Web Token
 * Claims registry names them: the registered claims (RFC 7519 §4.1),
 * OpenID Connect's (Core §2, §5.1, Front-Channel Logout §3), and those
 * OAuth access tokens carry (RFC 8693 §4, RFC 9068 §2.2), `amr` with its
 * values from RFC 8176.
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
    /** Who authenticated a Microsoft Entra ID account, set when that is not the token's issuer: a guest's home. */
    case IDP = 'idp';
    /** Microsoft Entra ID's optional account status: 0 for a member of the directory, 1 for a guest. */
    case ACCT = 'acct';
}
