<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Model;

use DmLab\AdminSso\Api\SamlPresetInterface;
use DmLab\AdminSso\Model\Saml\SamlPresetRegistry;
use DmLab\SsoCore\Api\ProviderPresetInterface;
use Magento\Framework\App\Config\ScopeConfigInterface;

/**
 * Resolves the admin-selected active provider into its registered OIDC or SAML preset.
 *
 * The OIDC {@see PresetRegistry} is checked first, so a code registered in both resolves to OIDC.
 * Returns null when nothing is selected or the selected code has no registered preset.
 */
class ActiveProviderResolver
{
    /** Config path holding the admin-selected active provider code. */
    public const XML_PATH_ACTIVE_PROVIDER = 'dmlab_admin_sso/general/active_provider';

    public const PROTOCOL_OIDC = 'oidc';
    public const PROTOCOL_SAML = 'saml';

    /**
     * @param ScopeConfigInterface $scopeConfig
     * @param PresetRegistry $presetRegistry
     * @param SamlPresetRegistry|null $samlPresetRegistry null = no SAML presets
     */
    public function __construct(
        private readonly ScopeConfigInterface $scopeConfig,
        private readonly PresetRegistry $presetRegistry,
        private readonly ?SamlPresetRegistry $samlPresetRegistry = null
    ) {
    }

    /**
     * Configured active provider code, or null when unset.
     */
    public function getActiveCode(): ?string
    {
        $code = $this->scopeConfig->getValue(self::XML_PATH_ACTIVE_PROVIDER);
        $code = is_string($code) ? trim($code) : '';

        return $code === '' ? null : $code;
    }

    /**
     * Protocol of the active provider ({@see self::PROTOCOL_OIDC} / {@see self::PROTOCOL_SAML}), or null.
     */
    public function getActiveProtocol(): ?string
    {
        $code = $this->getActiveCode();
        if ($code === null) {
            return null;
        }
        if ($this->presetRegistry->has($code)) {
            return self::PROTOCOL_OIDC;
        }
        if ($this->samlPresetRegistry !== null && $this->samlPresetRegistry->has($code)) {
            return self::PROTOCOL_SAML;
        }

        return null;
    }

    /**
     * Active SAML preset, or null when the active provider is not SAML.
     */
    public function getActiveSaml(): ?SamlPresetInterface
    {
        if ($this->getActiveProtocol() !== self::PROTOCOL_SAML) {
            return null;
        }

        return $this->samlPresetRegistry->get((string)$this->getActiveCode());
    }

    /**
     * Active OIDC provider preset, or null when none is selected, registered or the active one is SAML.
     */
    public function getActive(): ?ProviderPresetInterface
    {
        $code = $this->getActiveCode();
        if ($code === null || !$this->presetRegistry->has($code)) {
            return null;
        }

        return $this->presetRegistry->get($code);
    }
}
