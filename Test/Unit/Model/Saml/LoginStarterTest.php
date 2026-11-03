<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Test\Unit\Model\Saml;

use DmLab\AdminSso\Api\SamlPresetInterface;
use DmLab\AdminSso\Model\ActiveProviderResolver;
use DmLab\AdminSso\Model\Config;
use DmLab\AdminSso\Model\Saml\IdpMetadataProvider;
use DmLab\AdminSso\Model\Saml\LoginStarter;
use DmLab\AdminSso\Model\Saml\SpConfigProvider;
use DmLab\SsoCore\Api\SamlRequestStateStorageInterface;
use DmLab\SsoCore\Model\Saml\AuthnRequest;
use DmLab\SsoCore\Model\Saml\AuthnRequestFactory;
use DmLab\SsoCore\Model\Saml\IdpMetadata;
use DmLab\SsoCore\Model\Saml\SpConfig;
use Magento\Framework\Exception\LocalizedException;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\MockObject\Stub;
use PHPUnit\Framework\TestCase;

class LoginStarterTest extends TestCase
{
    private const IDP_URL = 'https://idp.example/sso?SAMLRequest=abc&RelayState=xyz';

    /** @var Config&Stub */
    private $config;

    /** @var ActiveProviderResolver&Stub */
    private $resolver;

    /** @var SpConfigProvider&Stub */
    private $spConfigProvider;

    /** @var IdpMetadataProvider&Stub */
    private $idpMetadataProvider;

    /** @var AuthnRequestFactory&MockObject */
    private $requestFactory;

    /** @var SamlRequestStateStorageInterface&MockObject */
    private $storage;

    /** @var LoginStarter */
    private LoginStarter $starter;

    protected function setUp(): void
    {
        $this->config = $this->createStub(Config::class);
        $this->resolver = $this->createStub(ActiveProviderResolver::class);
        $this->spConfigProvider = $this->createStub(SpConfigProvider::class);
        $this->idpMetadataProvider = $this->createStub(IdpMetadataProvider::class);
        $this->requestFactory = $this->createMock(AuthnRequestFactory::class);
        $this->storage = $this->createMock(SamlRequestStateStorageInterface::class);

        $this->starter = new LoginStarter(
            $this->config,
            $this->resolver,
            $this->spConfigProvider,
            $this->idpMetadataProvider,
            $this->requestFactory,
            $this->storage
        );
    }

    private function activate(): void
    {
        $this->config->method('isEnabled')->willReturn(true);
        $this->resolver->method('getActiveSaml')->willReturn($this->createStub(SamlPresetInterface::class));
    }

    private static function sp(): SpConfig
    {
        return new SpConfig(
            'https://magento.loc/admin/adminsso/saml/metadata/',
            'https://magento.loc/admin/adminsso/saml/acs/'
        );
    }

    public function testDisabledThrows(): void
    {
        $this->config->method('isEnabled')->willReturn(false);
        $this->requestFactory->expects(self::never())->method('create');
        $this->storage->expects(self::never())->method('save');

        $this->expectException(LocalizedException::class);
        $this->expectExceptionMessage('Admin SSO is disabled.');
        $this->starter->start();
    }

    public function testNoActiveSamlPresetThrows(): void
    {
        $this->config->method('isEnabled')->willReturn(true);
        $this->resolver->method('getActiveSaml')->willReturn(null);
        $this->requestFactory->expects(self::never())->method('create');
        $this->storage->expects(self::never())->method('save');

        $this->expectException(LocalizedException::class);
        $this->expectExceptionMessage('No admin SSO provider is configured.');
        $this->starter->start();
    }

    public function testMisconfiguredSpPropagates(): void
    {
        $this->activate();
        $this->spConfigProvider->method('get')
            ->willThrowException(new LocalizedException(__('SAML is misconfigured: %1', 'bad')));
        $this->requestFactory->expects(self::never())->method('create');
        $this->storage->expects(self::never())->method('save');

        $this->expectException(LocalizedException::class);
        $this->expectExceptionMessage('SAML is misconfigured: bad');
        $this->starter->start();
    }

    public function testMissingIdpMetadataPropagates(): void
    {
        $this->activate();
        $this->spConfigProvider->method('get')->willReturn(self::sp());
        $this->idpMetadataProvider->method('get')
            ->willThrowException(new LocalizedException(__('The SAML IdP metadata is not configured.')));
        $this->requestFactory->expects(self::never())->method('create');
        $this->storage->expects(self::never())->method('save');

        $this->expectException(LocalizedException::class);
        $this->expectExceptionMessage('The SAML IdP metadata is not configured.');
        $this->starter->start();
    }

    public function testSavesStateBeforeReturningUrl(): void
    {
        $this->activate();
        $sp = self::sp();
        $idp = new IdpMetadata('https://idp.example', 'https://idp.example/sso', ['MIIC']);
        $request = new AuthnRequest(self::IDP_URL, 'xyz', 'ONELOGIN_1', 'https://idp.example');
        $this->spConfigProvider->method('get')->willReturn($sp);
        $this->idpMetadataProvider->method('get')->willReturn($idp);
        $this->requestFactory->expects(self::once())->method('create')->with($sp, $idp)->willReturn($request);

        $saved = false;
        $this->storage->expects(self::once())->method('save')->with($request)
            ->willReturnCallback(static function () use (&$saved): void {
                $saved = true;
            });

        self::assertSame(self::IDP_URL, $this->starter->start());
        self::assertTrue($saved);
    }
}
