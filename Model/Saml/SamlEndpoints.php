<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Model\Saml;

use Magento\Backend\Model\UrlInterface as BackendUrlInterface;

/**
 * The only builder of the SAML SP URLs; IdPs compare them exactly (trailing slash included).
 */
class SamlEndpoints
{
    public const ACS_ROUTE = 'adminsso/saml/acs';
    public const METADATA_ROUTE = 'adminsso/saml/metadata';

    /**
     * @param BackendUrlInterface $backendUrl
     */
    public function __construct(private readonly BackendUrlInterface $backendUrl)
    {
    }

    /**
     * AssertionConsumerService (HTTP-POST) URL.
     */
    public function getAcsUrl(): string
    {
        return $this->backendUrl->getUrl(self::ACS_ROUTE, ['_nosecret' => true]);
    }

    /**
     * SP metadata URL (also the default SP entity ID).
     */
    public function getMetadataUrl(): string
    {
        return $this->backendUrl->getUrl(self::METADATA_ROUTE, ['_nosecret' => true]);
    }
}
