<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Test\Unit\Model\Saml;

use DmLab\AdminSso\Model\Config\Source\NameIdFormat;
use DmLab\AdminSso\Model\Config\Source\SamlMetadataSource;
use DmLab\AdminSso\Model\Saml\SamlConfig;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\Encryption\EncryptorInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class SamlConfigTest extends TestCase
{
    /** @var array<int,array{0:string,1:?string}> */
    private array $reads = [];

    /**
     * @param array<string,mixed> $values field → raw value
     * @param array<string,string> $decrypt
     */
    private function config(array $values, array $decrypt = []): SamlConfig
    {
        $raw = [];
        foreach ($values as $field => $value) {
            $raw[SamlConfig::BASE_PATH . '/' . $field] = $value;
        }
        $scopeConfig = $this->createStub(ScopeConfigInterface::class);
        $scopeConfig->method('getValue')->willReturnCallback(
            function (string $path, string $scope = ScopeConfigInterface::SCOPE_TYPE_DEFAULT) use ($raw) {
                $this->reads[] = [$path, $scope];

                return $raw[$path] ?? null;
            }
        );
        $scopeConfig->method('isSetFlag')->willReturnCallback(
            static fn (string $path) => (bool)($raw[$path] ?? false)
        );

        $encryptor = $this->createStub(EncryptorInterface::class);
        $encryptor->method('decrypt')->willReturnCallback(static fn (string $v) => $decrypt[$v] ?? '');

        return new SamlConfig($scopeConfig, $encryptor);
    }

    /**
     * @return array<string,array{0:string,1:string}>
     */
    public static function stringGetters(): array
    {
        return [
            'display name' => [SamlConfig::FIELD_DISPLAY_NAME, 'getDisplayName'],
            'metadata url' => [SamlConfig::FIELD_IDP_METADATA_URL, 'getIdpMetadataUrl'],
            'metadata xml' => [SamlConfig::FIELD_IDP_METADATA_XML, 'getIdpMetadataXml'],
            'idp entity id' => [SamlConfig::FIELD_IDP_ENTITY_ID, 'getIdpEntityId'],
            'sp entity id' => [SamlConfig::FIELD_SP_ENTITY_ID, 'getSpEntityId'],
            'sp certificate' => [SamlConfig::FIELD_SP_CERTIFICATE, 'getSpCertificate'],
            'email attribute' => [SamlConfig::FIELD_EMAIL_ATTRIBUTE, 'getEmailAttribute'],
            'name attribute' => [SamlConfig::FIELD_NAME_ATTRIBUTE, 'getNameAttribute'],
            'groups attribute' => [SamlConfig::FIELD_GROUPS_ATTRIBUTE, 'getGroupsAttribute'],
            'subject attribute' => [SamlConfig::FIELD_SUBJECT_ATTRIBUTE, 'getSubjectAttribute'],
        ];
    }

    #[DataProvider('stringGetters')]
    public function testStringGetterTrimsSetValue(string $field, string $getter): void
    {
        self::assertSame('value 1', $this->config([$field => "  value 1 \n"])->$getter());
    }

    #[DataProvider('stringGetters')]
    public function testStringGetterReturnsNullWhenBlankOrMissing(string $field, string $getter): void
    {
        self::assertNull($this->config([$field => " \n\t"])->$getter());
        self::assertNull($this->config([])->$getter());
        self::assertNull($this->config([$field => ['not', 'a', 'string']])->$getter());
    }

    /**
     * @return array<string,array{0:string,1:string}>
     */
    public static function flagGetters(): array
    {
        return [
            'sign requests' => [SamlConfig::FIELD_SIGN_AUTHN_REQUESTS, 'isSignAuthnRequests'],
            'encrypted' => [SamlConfig::FIELD_REQUIRE_ENCRYPTED_ASSERTIONS, 'isRequireEncryptedAssertions'],
            'trust email' => [SamlConfig::FIELD_TRUST_EMAIL, 'isTrustEmail'],
            'idp initiated' => [SamlConfig::FIELD_ALLOW_IDP_INITIATED, 'isAllowIdpInitiated'],
        ];
    }

    #[DataProvider('flagGetters')]
    public function testFlagGetterReadsIsSetFlag(string $field, string $getter): void
    {
        self::assertTrue($this->config([$field => '1'])->$getter());
        self::assertFalse($this->config([$field => '0'])->$getter());
        self::assertFalse($this->config([])->$getter());
    }

    public function testMetadataSourceDefaultsToUrl(): void
    {
        $field = SamlConfig::FIELD_IDP_METADATA_SOURCE;

        self::assertSame(SamlMetadataSource::XML, $this->config([$field => ' xml '])->getIdpMetadataSource());
        self::assertSame(SamlMetadataSource::URL, $this->config([$field => 'url'])->getIdpMetadataSource());
        self::assertSame(SamlMetadataSource::URL, $this->config([$field => ''])->getIdpMetadataSource());
        self::assertSame(SamlMetadataSource::URL, $this->config([$field => 'bogus'])->getIdpMetadataSource());
        self::assertSame(SamlMetadataSource::URL, $this->config([])->getIdpMetadataSource());
    }

    public function testNameIdFormatFallsBackToUnspecified(): void
    {
        $field = SamlConfig::FIELD_NAME_ID_FORMAT;

        self::assertSame(
            NameIdFormat::PERSISTENT,
            $this->config([$field => NameIdFormat::PERSISTENT])->getNameIdFormat()
        );
        self::assertSame(NameIdFormat::UNSPECIFIED, $this->config([$field => ' '])->getNameIdFormat());
        self::assertSame(NameIdFormat::UNSPECIFIED, $this->config([])->getNameIdFormat());
    }

    public function testPrivateKeyIsDecrypted(): void
    {
        $config = $this->config(
            [SamlConfig::FIELD_SP_PRIVATE_KEY => '0:3:blob'],
            ['0:3:blob' => "\n-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n"]
        );

        self::assertSame(
            "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----",
            $config->getSpPrivateKey()
        );
    }

    public function testPrivateKeyIsNullWhenMissingBlankOrUndecryptable(): void
    {
        self::assertNull($this->config([])->getSpPrivateKey());
        self::assertNull($this->config([SamlConfig::FIELD_SP_PRIVATE_KEY => ' '])->getSpPrivateKey());
        self::assertNull($this->config([SamlConfig::FIELD_SP_PRIVATE_KEY => 'stale'])->getSpPrivateKey());
    }

    public function testReadsDefaultScopeUnderSamlPath(): void
    {
        $this->config([])->getSpEntityId();

        self::assertSame(
            [['dmlab_admin_sso/saml/sp_entity_id', ScopeConfigInterface::SCOPE_TYPE_DEFAULT]],
            $this->reads
        );
    }
}
