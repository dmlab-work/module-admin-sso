<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Model\Saml;

use DmLab\SsoCore\Model\Saml\AttributeMap;

/**
 * Builds the sso-core attribute map: a configured attribute replaces that field's default candidates.
 */
class AttributeMapProvider
{
    /**
     * @param SamlConfig $config
     */
    public function __construct(private readonly SamlConfig $config)
    {
    }

    /**
     * Current attribute map.
     */
    public function get(): AttributeMap
    {
        return new AttributeMap(
            $this->candidates($this->config->getEmailAttribute(), AttributeMap::DEFAULT_EMAIL),
            $this->candidates($this->config->getNameAttribute(), AttributeMap::DEFAULT_NAME),
            AttributeMap::DEFAULT_GIVEN_NAME,
            AttributeMap::DEFAULT_SURNAME,
            $this->candidates($this->config->getGroupsAttribute(), AttributeMap::DEFAULT_GROUPS),
            $this->config->isTrustEmail(),
            $this->config->getSubjectAttribute()
        );
    }

    /**
     * Configured attribute alone, or the defaults.
     *
     * @param string|null $configured
     * @param string[] $defaults
     * @return string[]
     */
    private function candidates(?string $configured, array $defaults): array
    {
        return $configured === null ? $defaults : [$configured];
    }
}
