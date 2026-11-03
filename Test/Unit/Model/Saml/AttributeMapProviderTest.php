<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Test\Unit\Model\Saml;

use DmLab\AdminSso\Model\Saml\AttributeMapProvider;
use DmLab\AdminSso\Model\Saml\SamlConfig;
use DmLab\AdminSso\Test\Unit\Helper\SamlConfigStubTrait;
use DmLab\SsoCore\Model\Saml\AttributeMap;
use PHPUnit\Framework\TestCase;

class AttributeMapProviderTest extends TestCase
{
    use SamlConfigStubTrait;

    public function testDefaults(): void
    {
        $map = (new AttributeMapProvider($this->samlConfig([])))->get();

        $this->assertSame(AttributeMap::DEFAULT_EMAIL, $map->getEmail());
        $this->assertSame(AttributeMap::DEFAULT_NAME, $map->getName());
        $this->assertSame(AttributeMap::DEFAULT_GIVEN_NAME, $map->getGivenName());
        $this->assertSame(AttributeMap::DEFAULT_SURNAME, $map->getSurname());
        $this->assertSame(AttributeMap::DEFAULT_GROUPS, $map->getGroups());
        $this->assertFalse($map->isTrustEmail());
        $this->assertNull($map->getSubjectAttribute());
    }

    public function testConfiguredAttributesReplaceTheirCandidates(): void
    {
        $map = (new AttributeMapProvider($this->samlConfig([
            SamlConfig::FIELD_EMAIL_ATTRIBUTE => ' upn ',
            SamlConfig::FIELD_NAME_ATTRIBUTE => 'cn',
            SamlConfig::FIELD_GROUPS_ATTRIBUTE => 'Role',
            SamlConfig::FIELD_SUBJECT_ATTRIBUTE => 'objectGUID',
            SamlConfig::FIELD_TRUST_EMAIL => '1',
        ])))->get();

        $this->assertSame(['upn'], $map->getEmail());
        $this->assertSame(['cn'], $map->getName());
        $this->assertSame(AttributeMap::DEFAULT_GIVEN_NAME, $map->getGivenName());
        $this->assertSame(AttributeMap::DEFAULT_SURNAME, $map->getSurname());
        $this->assertSame(['Role'], $map->getGroups());
        $this->assertTrue($map->isTrustEmail());
        $this->assertSame('objectGUID', $map->getSubjectAttribute());
    }

    public function testBlankAttributesKeepDefaults(): void
    {
        $map = (new AttributeMapProvider($this->samlConfig([
            SamlConfig::FIELD_EMAIL_ATTRIBUTE => '  ',
            SamlConfig::FIELD_GROUPS_ATTRIBUTE => '',
            SamlConfig::FIELD_TRUST_EMAIL => '0',
        ])))->get();

        $this->assertSame(AttributeMap::DEFAULT_EMAIL, $map->getEmail());
        $this->assertSame(AttributeMap::DEFAULT_GROUPS, $map->getGroups());
        $this->assertFalse($map->isTrustEmail());
    }
}
