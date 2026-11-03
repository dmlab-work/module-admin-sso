<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Model\Saml;

use DmLab\SsoCore\Model\Saml\SpConfig;
use Magento\Framework\Exception\LocalizedException;

/**
 * Builds the sso-core SP configuration from {@see SamlConfig}.
 */
class SpConfigProvider
{
    /**
     * @param SamlConfig $config
     * @param SamlEndpoints $endpoints
     */
    public function __construct(
        private readonly SamlConfig $config,
        private readonly SamlEndpoints $endpoints
    ) {
    }

    /**
     * Current SP configuration.
     *
     * @throws LocalizedException when the configuration is invalid
     */
    public function get(): SpConfig
    {
        $certificate = $this->config->getSpCertificate();
        $privateKey = $this->config->getSpPrivateKey();
        // A lone certificate (key not saved yet) must not break login when nothing needs the pair.
        if ($certificate === null || $privateKey === null) {
            $certificate = $privateKey = null;
        }

        try {
            return new SpConfig(
                $this->config->getSpEntityId() ?? $this->endpoints->getMetadataUrl(),
                $this->endpoints->getAcsUrl(),
                $this->config->getNameIdFormat(),
                $certificate,
                $privateKey,
                $this->config->isSignAuthnRequests(),
                $this->config->isRequireEncryptedAssertions(),
                false,
                $this->config->isAllowIdpInitiated()
            );
        } catch (\InvalidArgumentException $e) {
            throw new LocalizedException(__('SAML is misconfigured: %1', $e->getMessage()), $e);
        }
    }
}
