<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Test\Unit\Model\Saml;

use DmLab\AdminSso\Api\SamlPresetInterface;
use DmLab\AdminSso\Model\Saml\SamlPresetRegistry;
use DmLab\SsoCore\Api\ProviderPresetInterface;
use Magento\Framework\Exception\NoSuchEntityException;
use PHPUnit\Framework\TestCase;

class SamlPresetRegistryTest extends TestCase
{
    private function preset(string $code): SamlPresetInterface
    {
        $preset = $this->createStub(SamlPresetInterface::class);
        $preset->method('getCode')->willReturn($code);

        return $preset;
    }

    public function testGetAllIndexesRegisteredPresetsByCode(): void
    {
        $saml = $this->preset('saml');
        $adfs = $this->preset('adfs');

        self::assertSame(['saml' => $saml, 'adfs' => $adfs], (new SamlPresetRegistry([$saml, $adfs]))->getAll());
    }

    public function testGetAllIsEmptyWhenNoPresetsRegistered(): void
    {
        self::assertSame([], (new SamlPresetRegistry())->getAll());
    }

    public function testGetReturnsRegisteredPreset(): void
    {
        $saml = $this->preset('saml');
        $registry = new SamlPresetRegistry([$saml]);

        self::assertTrue($registry->has('saml'));
        self::assertSame($saml, $registry->get('saml'));
    }

    public function testGetThrowsForUnregisteredCode(): void
    {
        $registry = new SamlPresetRegistry([$this->preset('saml')]);

        self::assertFalse($registry->has('adfs'));
        $this->expectException(NoSuchEntityException::class);
        $registry->get('adfs');
    }

    public function testConstructorRejectsNonSamlPreset(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new SamlPresetRegistry([new \stdClass()]);
    }

    public function testConstructorRejectsOidcPreset(): void
    {
        $oidc = $this->createStub(ProviderPresetInterface::class);
        $oidc->method('getCode')->willReturn('generic');

        $this->expectException(\InvalidArgumentException::class);
        new SamlPresetRegistry([$oidc]);
    }
}
