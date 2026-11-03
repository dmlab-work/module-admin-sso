<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Test\Unit\Model;

use DmLab\AdminSso\Api\SamlPresetInterface;
use DmLab\AdminSso\Model\ActiveProviderResolver;
use DmLab\AdminSso\Model\PresetRegistry;
use DmLab\AdminSso\Model\Saml\SamlPresetRegistry;
use DmLab\SsoCore\Api\ProviderPresetInterface;
use Magento\Framework\App\Config\ScopeConfigInterface;
use PHPUnit\Framework\TestCase;

class ActiveProviderResolverTest extends TestCase
{
    private function preset(string $code): ProviderPresetInterface
    {
        $preset = $this->createStub(ProviderPresetInterface::class);
        $preset->method('getCode')->willReturn($code);

        return $preset;
    }

    private function samlPreset(string $code): SamlPresetInterface
    {
        $preset = $this->createStub(SamlPresetInterface::class);
        $preset->method('getCode')->willReturn($code);

        return $preset;
    }

    private function resolver(?string $configValue, array $presets, array $samlPresets = []): ActiveProviderResolver
    {
        $scopeConfig = $this->createMock(ScopeConfigInterface::class);
        $scopeConfig->method('getValue')
            ->with(ActiveProviderResolver::XML_PATH_ACTIVE_PROVIDER)
            ->willReturn($configValue);

        return new ActiveProviderResolver(
            $scopeConfig,
            new PresetRegistry($presets),
            new SamlPresetRegistry($samlPresets)
        );
    }

    public function testOidcProtocol(): void
    {
        $resolver = $this->resolver('okta', [$this->preset('okta')], [$this->samlPreset('saml')]);

        self::assertSame(ActiveProviderResolver::PROTOCOL_OIDC, $resolver->getActiveProtocol());
        self::assertNull($resolver->getActiveSaml());
    }

    public function testSamlProtocol(): void
    {
        $saml = $this->samlPreset('saml');
        $resolver = $this->resolver('saml', [$this->preset('generic')], [$saml]);

        self::assertSame('oidc', ActiveProviderResolver::PROTOCOL_OIDC);
        self::assertSame('saml', ActiveProviderResolver::PROTOCOL_SAML);
        self::assertSame(ActiveProviderResolver::PROTOCOL_SAML, $resolver->getActiveProtocol());
        self::assertSame($saml, $resolver->getActiveSaml());
        self::assertNull($resolver->getActive());
    }

    public function testNoProtocolWhenNothingSelected(): void
    {
        $resolver = $this->resolver(null, [$this->preset('okta')], [$this->samlPreset('saml')]);

        self::assertNull($resolver->getActiveProtocol());
        self::assertNull($resolver->getActiveSaml());
    }

    public function testNoProtocolForUnknownCode(): void
    {
        $resolver = $this->resolver('adfs', [$this->preset('okta')], [$this->samlPreset('saml')]);

        self::assertNull($resolver->getActiveProtocol());
        self::assertNull($resolver->getActiveSaml());
        self::assertNull($resolver->getActive());
    }

    public function testCodeClashResolvesToOidc(): void
    {
        $oidc = $this->preset('sso');
        $resolver = $this->resolver('sso', [$oidc], [$this->samlPreset('sso')]);

        self::assertSame(ActiveProviderResolver::PROTOCOL_OIDC, $resolver->getActiveProtocol());
        self::assertSame($oidc, $resolver->getActive());
        self::assertNull($resolver->getActiveSaml());
    }

    public function testGetActiveReturnsSelectedPreset(): void
    {
        $okta = $this->preset('okta');
        $resolver = $this->resolver('okta', [$okta, $this->preset('azure')]);

        self::assertSame('okta', $resolver->getActiveCode());
        self::assertSame($okta, $resolver->getActive());
    }

    public function testGetActiveReturnsNullWhenNothingSelected(): void
    {
        $resolver = $this->resolver(null, [$this->preset('okta')]);

        self::assertNull($resolver->getActiveCode());
        self::assertNull($resolver->getActive());
    }

    public function testGetActiveCodeTrimsAndTreatsBlankAsUnset(): void
    {
        $resolver = $this->resolver('   ', [$this->preset('okta')]);

        self::assertNull($resolver->getActiveCode());
        self::assertNull($resolver->getActive());
    }

    public function testGetActiveReturnsNullWhenSelectedCodeNotRegistered(): void
    {
        $resolver = $this->resolver('azure', [$this->preset('okta')]);

        self::assertSame('azure', $resolver->getActiveCode());
        self::assertNull($resolver->getActive());
    }
}
