<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Test\Unit\Model\Saml;

use DmLab\AdminSso\Model\Saml\SamlRequestState;
use DmLab\SsoCore\Api\Data\SamlRequestStateInterface;
use PHPUnit\Framework\TestCase;

class SamlRequestStateTest extends TestCase
{
    public function testExposesItsValues(): void
    {
        $state = new SamlRequestState('relay', 'ONELOGIN_1', 'https://idp.example/saml');

        self::assertInstanceOf(SamlRequestStateInterface::class, $state);
        self::assertSame('relay', $state->getRelayState());
        self::assertSame('ONELOGIN_1', $state->getRequestId());
        self::assertSame('https://idp.example/saml', $state->getIdpEntityId());
    }
}
