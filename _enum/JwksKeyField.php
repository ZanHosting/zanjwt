<?php

declare(strict_types=1);

namespace ZanHosting\ZanJwt\_enum;

use ZanHosting\ZanJwt\ZanJwt;
use ZanHosting\ZanLingo\_attribute\PackageTexts;
use ZanHosting\ZanLingo\_interface\LocalizedString;
use ZanHosting\ZanUtils\_interface\Field;

/**
 * Field names of `JwksKey`.
 *
 * @internal
 */
#[PackageTexts(ZanJwt::class)]
enum JwksKeyField: string implements Field, LocalizedString
{
    case KID = 'kid';
    case KTY = 'kty';
    case ALG = 'alg';
    case USE = 'use';
    case CRV = 'crv';
    case X = 'x';
    case Y = 'y';
    case N = 'n';
    case E = 'e';
    case PUB = 'pub';
}
