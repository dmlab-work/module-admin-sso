<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Test\Unit\Model\Saml;

use DmLab\AdminSso\Model\Config\Source\NameIdFormat;
use DmLab\AdminSso\Model\Saml\SamlConfig;
use DmLab\AdminSso\Model\Saml\SamlEndpoints;
use DmLab\AdminSso\Model\Saml\SpConfigProvider;
use DmLab\AdminSso\Test\Unit\Helper\SamlConfigStubTrait;
use Magento\Framework\Exception\LocalizedException;
use PHPUnit\Framework\TestCase;

class SpConfigProviderTest extends TestCase
{
    use SamlConfigStubTrait;

    private const ACS = 'https://magento.loc/admin/adminsso/saml/acs/';
    private const METADATA = 'https://magento.loc/admin/adminsso/saml/metadata/';

    /** @var array{cert: string, key: string}|null */
    private static ?array $pair = null;

    /**
     * @param array<string,mixed> $values
     */
    private function provider(array $values): SpConfigProvider
    {
        $endpoints = $this->createStub(SamlEndpoints::class);
        $endpoints->method('getAcsUrl')->willReturn(self::ACS);
        $endpoints->method('getMetadataUrl')->willReturn(self::METADATA);

        return new SpConfigProvider($this->samlConfig($values), $endpoints);
    }

    /**
     * @return array{cert: string, key: string}
     */
    private static function pair(): array
    {
        if (self::$pair === null) {
            $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
            $cert = openssl_csr_sign(openssl_csr_new(['commonName' => 'sp'], $key), null, $key, 1);
            openssl_x509_export($cert, $certPem);
            openssl_pkey_export($key, $keyPem);
            self::$pair = ['cert' => $certPem, 'key' => $keyPem];
        }

        return self::$pair;
    }

    public function testDefaultsToMetadataUrlAsEntityId(): void
    {
        $sp = $this->provider([])->get();

        $this->assertSame(self::METADATA, $sp->getEntityId());
        $this->assertSame(self::ACS, $sp->getAcsUrl());
        $this->assertSame(NameIdFormat::UNSPECIFIED, $sp->getNameIdFormat());
        $this->assertNull($sp->getCertificate());
        $this->assertNull($sp->getPrivateKey());
        $this->assertFalse($sp->signAuthnRequests());
        $this->assertFalse($sp->requireEncryptedAssertions());
        $this->assertFalse($sp->wantMessagesSigned());
        $this->assertFalse($sp->allowIdpInitiated());
    }

    public function testConfiguredValuesAndFlagsPassThrough(): void
    {
        $pair = self::pair();
        $sp = $this->provider([
            SamlConfig::FIELD_SP_ENTITY_ID => 'urn:magento:admin',
            SamlConfig::FIELD_NAME_ID_FORMAT => NameIdFormat::PERSISTENT,
            SamlConfig::FIELD_SP_CERTIFICATE => $pair['cert'],
            SamlConfig::FIELD_SP_PRIVATE_KEY => 'enc:' . $pair['key'],
            SamlConfig::FIELD_SIGN_AUTHN_REQUESTS => '1',
            SamlConfig::FIELD_REQUIRE_ENCRYPTED_ASSERTIONS => '1',
            SamlConfig::FIELD_ALLOW_IDP_INITIATED => '1',
        ])->get();

        $this->assertSame('urn:magento:admin', $sp->getEntityId());
        $this->assertSame(NameIdFormat::PERSISTENT, $sp->getNameIdFormat());
        $this->assertSame(trim($pair['cert']), $sp->getCertificate());
        $this->assertSame(trim($pair['key']), $sp->getPrivateKey());
        $this->assertTrue($sp->signAuthnRequests());
        $this->assertTrue($sp->requireEncryptedAssertions());
        $this->assertTrue($sp->allowIdpInitiated());
    }

    public function testLoneCertificateIsDropped(): void
    {
        $sp = $this->provider([SamlConfig::FIELD_SP_CERTIFICATE => self::pair()['cert']])->get();

        $this->assertNull($sp->getCertificate());
        $this->assertNull($sp->getPrivateKey());
    }

    public function testLoneKeyIsDropped(): void
    {
        $sp = $this->provider([SamlConfig::FIELD_SP_PRIVATE_KEY => 'enc:' . self::pair()['key']])->get();

        $this->assertNull($sp->getCertificate());
        $this->assertNull($sp->getPrivateKey());
    }

    public function testSigningWithoutKeyPairIsMisconfigured(): void
    {
        $this->expectException(LocalizedException::class);
        $this->expectExceptionMessage('SAML is misconfigured: SAML SP certificate and private key are required');

        $this->provider([
            SamlConfig::FIELD_SP_CERTIFICATE => self::pair()['cert'],
            SamlConfig::FIELD_SIGN_AUTHN_REQUESTS => '1',
        ])->get();
    }

    public function testInvalidValueIsChained(): void
    {
        try {
            $this->provider([
                SamlConfig::FIELD_SP_CERTIFICATE => self::pair()['cert'],
                SamlConfig::FIELD_SP_PRIVATE_KEY => 'enc:not-a-key',
            ])->get();
            $this->fail('Expected LocalizedException.');
        } catch (LocalizedException $e) {
            $this->assertStringStartsWith('SAML is misconfigured: ', $e->getMessage());
            $this->assertInstanceOf(\InvalidArgumentException::class, $e->getPrevious());
        }
    }
}
