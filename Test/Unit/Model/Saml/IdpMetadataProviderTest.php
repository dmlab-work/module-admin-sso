<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Test\Unit\Model\Saml;

use DmLab\AdminSso\Model\Config\Source\SamlMetadataSource;
use DmLab\AdminSso\Model\Saml\IdpMetadataProvider;
use DmLab\AdminSso\Model\Saml\SamlConfig;
use DmLab\AdminSso\Test\Unit\Helper\SamlConfigStubTrait;
use DmLab\SsoCore\Exception\SamlMetadataException;
use DmLab\SsoCore\Model\Saml\IdpMetadata;
use DmLab\SsoCore\Model\Saml\IdpMetadataClient;
use DmLab\SsoCore\Model\Saml\IdpMetadataParser;
use Magento\Framework\Exception\LocalizedException;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;

class IdpMetadataProviderTest extends TestCase
{
    use SamlConfigStubTrait;

    private const URL = 'https://login.example.com/federationmetadata.xml?appid=abc';
    private const XML = '<md:EntityDescriptor/>';

    /** @var IdpMetadataClient&MockObject */
    private IdpMetadataClient $client;

    /** @var IdpMetadataParser&MockObject */
    private IdpMetadataParser $parser;

    /** @var LoggerInterface&MockObject */
    private LoggerInterface $logger;

    /** @var IdpMetadata */
    private IdpMetadata $metadata;

    protected function setUp(): void
    {
        $this->client = $this->createMock(IdpMetadataClient::class);
        $this->parser = $this->createMock(IdpMetadataParser::class);
        $this->logger = $this->createMock(LoggerInterface::class);
        $this->metadata = new IdpMetadata('https://idp.example', 'https://idp.example/sso', ['MIIC']);
    }

    /**
     * @param array<string,mixed> $values
     */
    private function provider(array $values): IdpMetadataProvider
    {
        return new IdpMetadataProvider($this->samlConfig($values), $this->client, $this->parser, $this->logger);
    }

    public function testUrlSourceFetchesWithEntityId(): void
    {
        $this->client->expects($this->once())->method('fetch')->with(self::URL, 'https://idp.example')
            ->willReturn($this->metadata);
        $this->parser->expects($this->never())->method('parse');
        $this->logger->expects($this->never())->method('error');

        $this->assertSame($this->metadata, $this->provider([
            SamlConfig::FIELD_IDP_METADATA_URL => self::URL,
            SamlConfig::FIELD_IDP_METADATA_XML => self::XML,
            SamlConfig::FIELD_IDP_ENTITY_ID => 'https://idp.example',
        ])->get());
    }

    public function testXmlSourceParsesWithoutEntityId(): void
    {
        $this->parser->expects($this->once())->method('parse')->with(self::XML, null)->willReturn($this->metadata);
        $this->client->expects($this->never())->method('fetch');
        $this->logger->expects($this->never())->method('error');

        $this->assertSame($this->metadata, $this->provider([
            SamlConfig::FIELD_IDP_METADATA_SOURCE => SamlMetadataSource::XML,
            SamlConfig::FIELD_IDP_METADATA_URL => self::URL,
            SamlConfig::FIELD_IDP_METADATA_XML => self::XML,
        ])->get());
    }

    private function expectNoLoad(): void
    {
        $this->client->expects($this->never())->method('fetch');
        $this->parser->expects($this->never())->method('parse');
        $this->logger->expects($this->never())->method('error');
    }

    public function testMissingUrlIsNotConfigured(): void
    {
        $this->expectNoLoad();
        $this->expectException(LocalizedException::class);
        $this->expectExceptionMessage('The SAML IdP metadata is not configured.');

        $this->provider([SamlConfig::FIELD_IDP_METADATA_XML => self::XML])->get();
    }

    public function testMissingXmlIsNotConfigured(): void
    {
        $this->expectNoLoad();
        $this->expectException(LocalizedException::class);
        $this->expectExceptionMessage('The SAML IdP metadata is not configured.');

        $this->provider([
            SamlConfig::FIELD_IDP_METADATA_SOURCE => SamlMetadataSource::XML,
            SamlConfig::FIELD_IDP_METADATA_URL => self::URL,
        ])->get();
    }

    public function testFetchErrorIsLoggedAndHidden(): void
    {
        $cause = new SamlMetadataException('HTTP 503 for "' . self::URL . '"');
        $this->client->expects($this->once())->method('fetch')->willThrowException($cause);
        $this->parser->expects($this->never())->method('parse');
        $this->logger->expects($this->once())->method('error')
            ->with($this->stringContains('HTTP 503'));

        try {
            $this->provider([SamlConfig::FIELD_IDP_METADATA_URL => self::URL])->get();
            $this->fail('Expected LocalizedException.');
        } catch (LocalizedException $e) {
            $this->assertSame('The SAML IdP metadata could not be loaded.', $e->getMessage());
            $this->assertSame($cause, $e->getPrevious());
        }
    }
}
