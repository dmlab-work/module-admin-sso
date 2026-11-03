<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Model\Saml;

use DmLab\AdminSso\Model\ActiveProviderResolver;
use DmLab\AdminSso\Model\Config;
use DmLab\SsoCore\Api\Data\IdentityInterface;
use DmLab\SsoCore\Api\SamlRequestStateStorageInterface;
use DmLab\SsoCore\Exception\SamlResponseException;
use DmLab\SsoCore\Model\Saml\ResponseValidator;
use DmLab\SsoCore\Model\Saml\SamlIdentityFactory;
use Magento\Framework\Exception\LocalizedException;

/**
 * Turns a posted SAML response into a verified identity; provisioning and the session happen in the controller.
 */
class AcsHandler
{
    /** Length of the `admin_user` identity link columns. */
    private const MAX_LINK_LENGTH = 255;

    /**
     * @param Config $config
     * @param ActiveProviderResolver $activeProviderResolver
     * @param SamlRequestStateStorageInterface $stateStorage
     * @param SpConfigProvider $spConfigProvider
     * @param IdpMetadataProvider $idpMetadataProvider
     * @param ResponseValidator $responseValidator
     * @param SamlIdentityFactory $identityFactory
     * @param AttributeMapProvider $attributeMapProvider
     */
    public function __construct(
        private readonly Config $config,
        private readonly ActiveProviderResolver $activeProviderResolver,
        private readonly SamlRequestStateStorageInterface $stateStorage,
        private readonly SpConfigProvider $spConfigProvider,
        private readonly IdpMetadataProvider $idpMetadataProvider,
        private readonly ResponseValidator $responseValidator,
        private readonly SamlIdentityFactory $identityFactory,
        private readonly AttributeMapProvider $attributeMapProvider
    ) {
    }

    /**
     * Validate the response against the request state bound to this browser.
     *
     * @param string $samlResponse base64 `SAMLResponse` POST value
     * @param string $relayState `RelayState` POST value; empty = unsolicited
     * @throws LocalizedException when SSO is off, SAML is not active or misconfigured, or the identity is unusable
     * @throws SamlResponseException when the response is rejected
     */
    public function handle(string $samlResponse, string $relayState): IdentityInterface
    {
        if (!$this->config->isEnabled()) {
            throw new LocalizedException(__('Admin SSO is disabled.'));
        }
        if ($this->activeProviderResolver->getActiveSaml() === null) {
            throw new LocalizedException(__('No admin SSO provider is configured.'));
        }

        $sp = $this->spConfigProvider->get();
        $idp = $this->idpMetadataProvider->get();
        $state = $relayState !== '' ? $this->stateStorage->consume($relayState) : null;
        $assertion = $this->responseValidator->validate($samlResponse, $sp, $idp, $state);

        try {
            $identity = $this->identityFactory->create($assertion, $this->attributeMapProvider->get());
        } catch (\InvalidArgumentException $e) {
            throw new LocalizedException(__('The SAML response carried no usable user identifier.'), $e);
        }

        if (strlen($identity->getSubjectId()) > self::MAX_LINK_LENGTH
            || strlen($identity->getIssuer()) > self::MAX_LINK_LENGTH
        ) {
            throw new LocalizedException(__('The SAML user identifier or issuer is too long.'));
        }

        return $identity;
    }
}
