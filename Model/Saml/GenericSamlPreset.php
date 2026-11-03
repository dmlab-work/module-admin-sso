<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Model\Saml;

use DmLab\AdminSso\Api\SamlPresetInterface;

/**
 * Built-in SAML preset for any SAML 2.0 IdP, fully driven by {@see SamlConfig}.
 */
class GenericSamlPreset implements SamlPresetInterface
{
    public const CODE = 'saml';

    private const DEFAULT_DISPLAY_NAME = 'SSO';

    /**
     * @param SamlConfig $config
     */
    public function __construct(private readonly SamlConfig $config)
    {
    }

    /**
     * @inheritDoc
     */
    public function getCode(): string
    {
        return self::CODE;
    }

    /**
     * @inheritDoc
     */
    public function getLabel(): string
    {
        return 'Generic SAML 2.0';
    }

    /**
     * @inheritDoc
     */
    public function getButtonLabel(): string
    {
        return 'Sign in with ' . ($this->config->getDisplayName() ?? self::DEFAULT_DISPLAY_NAME);
    }

    /**
     * @inheritDoc
     */
    public function getButtonIconUrl(): ?string
    {
        return null;
    }
}
