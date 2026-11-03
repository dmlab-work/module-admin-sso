<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Test\Unit\Model\Saml;

use DmLab\AdminSso\Api\SamlPresetInterface;
use DmLab\AdminSso\Model\Saml\GenericSamlPreset;
use DmLab\AdminSso\Model\Saml\SamlConfig;
use PHPUnit\Framework\TestCase;

class GenericSamlPresetTest extends TestCase
{
    private function preset(?string $displayName): GenericSamlPreset
    {
        $config = $this->createStub(SamlConfig::class);
        $config->method('getDisplayName')->willReturn($displayName);

        return new GenericSamlPreset($config);
    }

    public function testIdentity(): void
    {
        $preset = $this->preset(null);

        self::assertInstanceOf(SamlPresetInterface::class, $preset);
        self::assertSame('saml', GenericSamlPreset::CODE);
        self::assertSame('saml', $preset->getCode());
        self::assertSame('Generic SAML 2.0', $preset->getLabel());
        self::assertNull($preset->getButtonIconUrl());
    }

    public function testButtonLabelDefaultsToSso(): void
    {
        self::assertSame('Sign in with SSO', $this->preset(null)->getButtonLabel());
    }

    public function testButtonLabelUsesConfiguredDisplayName(): void
    {
        self::assertSame('Sign in with AD FS', $this->preset('AD FS')->getButtonLabel());
    }
}
