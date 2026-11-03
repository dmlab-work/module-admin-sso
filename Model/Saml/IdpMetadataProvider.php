<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Model\Saml;

use DmLab\AdminSso\Model\Config\Source\SamlMetadataSource;
use DmLab\SsoCore\Exception\SamlMetadataException;
use DmLab\SsoCore\Model\Saml\IdpMetadata;
use DmLab\SsoCore\Model\Saml\IdpMetadataClient;
use DmLab\SsoCore\Model\Saml\IdpMetadataParser;
use Magento\Framework\Exception\LocalizedException;
use Psr\Log\LoggerInterface;

/**
 * Loads the IdP metadata from the configured source (URL or pasted XML).
 */
class IdpMetadataProvider
{
    /**
     * @param SamlConfig $config
     * @param IdpMetadataClient $client
     * @param IdpMetadataParser $parser
     * @param LoggerInterface $logger
     */
    public function __construct(
        private readonly SamlConfig $config,
        private readonly IdpMetadataClient $client,
        private readonly IdpMetadataParser $parser,
        private readonly LoggerInterface $logger
    ) {
    }

    /**
     * Current IdP metadata.
     *
     * @throws LocalizedException when not configured or unloadable
     */
    public function get(): IdpMetadata
    {
        $entityId = $this->config->getIdpEntityId();
        $isUrl = $this->config->getIdpMetadataSource() === SamlMetadataSource::URL;
        $value = $isUrl ? $this->config->getIdpMetadataUrl() : $this->config->getIdpMetadataXml();
        if ($value === null) {
            throw new LocalizedException(__('The SAML IdP metadata is not configured.'));
        }

        try {
            return $isUrl ? $this->client->fetch($value, $entityId) : $this->parser->parse($value, $entityId);
        } catch (SamlMetadataException $e) {
            $this->logger->error('Admin SSO: SAML IdP metadata could not be loaded: ' . $e->getMessage());
            throw new LocalizedException(__('The SAML IdP metadata could not be loaded.'), $e);
        }
    }
}
