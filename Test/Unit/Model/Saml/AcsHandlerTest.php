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
use DmLab\AdminSso\Model\Saml\AcsHandler;
use DmLab\AdminSso\Model\Saml\AttributeMapProvider;
use DmLab\AdminSso\Model\Saml\IdpMetadataProvider;
use DmLab\AdminSso\Model\Saml\SamlRequestState;
use DmLab\AdminSso\Model\Saml\SpConfigProvider;
use DmLab\SsoCore\Api\SamlRequestStateStorageInterface;
use DmLab\SsoCore\Exception\SamlResponseException;
use DmLab\SsoCore\Model\Data\Identity;
use DmLab\SsoCore\Model\Saml\AttributeMap;
use DmLab\SsoCore\Model\Saml\IdpMetadata;
use DmLab\SsoCore\Model\Saml\ResponseValidator;
use DmLab\SsoCore\Model\Saml\SamlAssertion;
use DmLab\SsoCore\Model\Saml\SamlIdentityFactory;
use DmLab\SsoCore\Model\Saml\SpConfig;
use Magento\Framework\Exception\LocalizedException;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\MockObject\Stub;
use PHPUnit\Framework\TestCase;

#[AllowMockObjectsWithoutExpectations]
class AcsHandlerTest extends TestCase
{
    private const IDP = 'https://idp.example';

    /** @var Config&Stub */
    private $config;

    /** @var ActiveProviderResolver&Stub */
    private $resolver;

    /** @var SamlRequestStateStorageInterface&MockObject */
    private $storage;

    /** @var ResponseValidator&MockObject */
    private $validator;

    /** @var SamlIdentityFactory&MockObject */
    private $identityFactory;

    /** @var SpConfig */
    private SpConfig $sp;

    /** @var IdpMetadata */
    private IdpMetadata $idp;

    /** @var AttributeMap */
    private AttributeMap $map;

    /** @var SamlAssertion */
    private SamlAssertion $assertion;

    /** @var AcsHandler */
    private AcsHandler $handler;

    protected function setUp(): void
    {
        $this->config = $this->createStub(Config::class);
        $this->resolver = $this->createStub(ActiveProviderResolver::class);
        $this->storage = $this->createMock(SamlRequestStateStorageInterface::class);
        $this->validator = $this->createMock(ResponseValidator::class);
        $this->identityFactory = $this->createMock(SamlIdentityFactory::class);

        $this->sp = new SpConfig(
            'https://magento.loc/admin/adminsso/saml/metadata/',
            'https://magento.loc/admin/adminsso/saml/acs/'
        );
        $this->idp = new IdpMetadata(self::IDP, 'https://idp.example/sso', ['MIIC']);
        $this->map = new AttributeMap();
        $this->assertion = new SamlAssertion(self::IDP, 'name-id', null, null, [], '_a1', 2000000000, 1700000000);

        $spProvider = $this->createStub(SpConfigProvider::class);
        $spProvider->method('get')->willReturn($this->sp);
        $idpProvider = $this->createStub(IdpMetadataProvider::class);
        $idpProvider->method('get')->willReturn($this->idp);
        $mapProvider = $this->createStub(AttributeMapProvider::class);
        $mapProvider->method('get')->willReturn($this->map);

        $this->handler = new AcsHandler(
            $this->config,
            $this->resolver,
            $this->storage,
            $spProvider,
            $idpProvider,
            $this->validator,
            $this->identityFactory,
            $mapProvider
        );
    }

    private function activate(): void
    {
        $this->config->method('isEnabled')->willReturn(true);
        $this->resolver->method('getActiveSaml')->willReturn($this->createStub(SamlPresetInterface::class));
    }

    public function testDisabledThrows(): void
    {
        $this->config->method('isEnabled')->willReturn(false);
        $this->storage->expects(self::never())->method('consume');
        $this->validator->expects(self::never())->method('validate');

        $this->expectException(LocalizedException::class);
        $this->expectExceptionMessage('Admin SSO is disabled.');
        $this->handler->handle('resp', 'rs');
    }

    public function testNoActiveSamlPresetThrows(): void
    {
        $this->config->method('isEnabled')->willReturn(true);
        $this->resolver->method('getActiveSaml')->willReturn(null);
        $this->storage->expects(self::never())->method('consume');
        $this->validator->expects(self::never())->method('validate');

        $this->expectException(LocalizedException::class);
        $this->expectExceptionMessage('No admin SSO provider is configured.');
        $this->handler->handle('resp', 'rs');
    }

    public function testSolicitedResponseUsesConsumedState(): void
    {
        $this->activate();
        $state = new SamlRequestState('rs', 'ONELOGIN_1', self::IDP);
        $identity = new Identity('name-id', 'u@example.com', 'U', ['admins'], false, self::IDP);

        $this->storage->expects(self::once())->method('consume')->with('rs')->willReturn($state);
        $this->validator->expects(self::once())->method('validate')
            ->with('resp', $this->sp, $this->idp, $state)
            ->willReturn($this->assertion);
        $this->identityFactory->expects(self::once())->method('create')
            ->with($this->assertion, $this->map)
            ->willReturn($identity);

        self::assertSame($identity, $this->handler->handle('resp', 'rs'));
    }

    public function testEmptyRelayStateIsUnsolicited(): void
    {
        $this->activate();
        $identity = new Identity('name-id', null, null, [], false, self::IDP);

        $this->storage->expects(self::never())->method('consume');
        $this->validator->expects(self::once())->method('validate')
            ->with('resp', $this->sp, $this->idp, null)
            ->willReturn($this->assertion);
        $this->identityFactory->method('create')->willReturn($identity);

        self::assertSame($identity, $this->handler->handle('resp', ''));
    }

    public function testUnknownRelayStatePassesNullState(): void
    {
        $this->activate();
        $this->storage->expects(self::once())->method('consume')->with('forged')->willReturn(null);
        $this->validator->expects(self::once())->method('validate')
            ->with('resp', $this->sp, $this->idp, null)
            ->willReturn($this->assertion);
        $this->identityFactory->method('create')->willReturn(new Identity('name-id', null, null, [], false, self::IDP));

        $this->handler->handle('resp', 'forged');
    }

    public function testValidatorExceptionPropagates(): void
    {
        $this->activate();
        $this->storage->method('consume')->willReturn(null);
        $error = new SamlResponseException('invalid_signature', 'bad signature');
        $this->validator->method('validate')->willThrowException($error);
        $this->identityFactory->expects(self::never())->method('create');

        $this->expectExceptionObject($error);
        $this->handler->handle('resp', 'rs');
    }

    public function testMissingSubjectBecomesLocalizedException(): void
    {
        $this->activate();
        $this->validator->method('validate')->willReturn($this->assertion);
        $this->identityFactory->method('create')
            ->willThrowException(new \InvalidArgumentException('SAML assertion has an empty NameID.'));

        $this->expectException(LocalizedException::class);
        $this->expectExceptionMessage('The SAML response carried no usable user identifier.');
        $this->handler->handle('resp', '');
    }

    public function testOverlongSubjectThrows(): void
    {
        $this->activate();
        $this->validator->method('validate')->willReturn($this->assertion);
        $this->identityFactory->method('create')
            ->willReturn(new Identity(str_repeat('s', 256), null, null, [], false, self::IDP));

        $this->expectException(LocalizedException::class);
        $this->expectExceptionMessage('The SAML user identifier or issuer is too long.');
        $this->handler->handle('resp', '');
    }

    public function testOverlongIssuerThrows(): void
    {
        $this->activate();
        $this->validator->method('validate')->willReturn($this->assertion);
        $this->identityFactory->method('create')
            ->willReturn(new Identity('name-id', null, null, [], false, 'https://' . str_repeat('i', 248)));

        $this->expectException(LocalizedException::class);
        $this->expectExceptionMessage('The SAML user identifier or issuer is too long.');
        $this->handler->handle('resp', '');
    }

    public function testMaxLengthSubjectAndIssuerAccepted(): void
    {
        $this->activate();
        $identity = new Identity(str_repeat('s', 255), null, null, [], false, str_repeat('i', 255));
        $this->validator->method('validate')->willReturn($this->assertion);
        $this->identityFactory->method('create')->willReturn($identity);

        self::assertSame($identity, $this->handler->handle('resp', ''));
    }
}
