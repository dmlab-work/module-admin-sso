<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Model\Saml;

use DmLab\AdminSso\Model\ActiveProviderResolver;
use DmLab\AdminSso\Model\Config;
use DmLab\SsoCore\Api\SamlRequestStateStorageInterface;
use DmLab\SsoCore\Model\Saml\AuthnRequestFactory;
use Magento\Framework\Exception\LocalizedException;

/**
 * Starts the SP-initiated admin SAML login: builds the AuthnRequest, stores its state, returns the IdP URL.
 */
class LoginStarter
{
    /**
     * @param Config $config
     * @param ActiveProviderResolver $activeProviderResolver
     * @param SpConfigProvider $spConfigProvider
     * @param IdpMetadataProvider $idpMetadataProvider
     * @param AuthnRequestFactory $authnRequestFactory
     * @param SamlRequestStateStorageInterface $stateStorage
     */
    public function __construct(
        private readonly Config $config,
        private readonly ActiveProviderResolver $activeProviderResolver,
        private readonly SpConfigProvider $spConfigProvider,
        private readonly IdpMetadataProvider $idpMetadataProvider,
        private readonly AuthnRequestFactory $authnRequestFactory,
        private readonly SamlRequestStateStorageInterface $stateStorage
    ) {
    }

    /**
     * Build the IdP redirect URL and persist the request state.
     *
     * @throws LocalizedException when SSO is disabled, no SAML provider is active, or SAML is misconfigured
     */
    public function start(): string
    {
        if (!$this->config->isEnabled()) {
            throw new LocalizedException(__('Admin SSO is disabled.'));
        }
        if ($this->activeProviderResolver->getActiveSaml() === null) {
            throw new LocalizedException(__('No admin SSO provider is configured.'));
        }

        $request = $this->authnRequestFactory->create(
            $this->spConfigProvider->get(),
            $this->idpMetadataProvider->get()
        );
        $this->stateStorage->save($request);

        return $request->getUrl();
    }
}
