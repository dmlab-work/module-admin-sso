<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Model\Saml;

use DmLab\AdminSso\Api\SamlPresetInterface;
use Magento\Framework\Exception\NoSuchEntityException;

/**
 * Di-merged collection of SAML presets (the SAML counterpart of {@see \DmLab\AdminSso\Model\PresetRegistry}).
 */
class SamlPresetRegistry
{
    /** @var array<string,SamlPresetInterface> */
    private array $presets = [];

    /**
     * @param SamlPresetInterface[] $presets di-merged SAML presets
     */
    public function __construct(array $presets = [])
    {
        foreach ($presets as $preset) {
            if (!$preset instanceof SamlPresetInterface) {
                throw new \InvalidArgumentException(
                    'Registered SAML preset must implement ' . SamlPresetInterface::class . '.'
                );
            }
            $this->presets[$preset->getCode()] = $preset;
        }
    }

    /**
     * Whether a SAML preset is registered for the given code.
     *
     * @param string $code
     */
    public function has(string $code): bool
    {
        return isset($this->presets[$code]);
    }

    /**
     * Registered SAML preset for the given code.
     *
     * @param string $code
     * @throws NoSuchEntityException when no preset is registered for the code
     */
    public function get(string $code): SamlPresetInterface
    {
        if (!isset($this->presets[$code])) {
            throw new NoSuchEntityException(
                __('No SAML provider preset is registered for code "%1".', $code)
            );
        }

        return $this->presets[$code];
    }

    /**
     * All registered SAML presets, keyed by their machine code.
     *
     * @return array<string,SamlPresetInterface>
     */
    public function getAll(): array
    {
        return $this->presets;
    }
}
