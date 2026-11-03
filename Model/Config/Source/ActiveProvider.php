<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Model\Config\Source;

use DmLab\AdminSso\Model\PresetRegistry;
use DmLab\AdminSso\Model\Saml\SamlPresetRegistry;
use Magento\Framework\Data\OptionSourceInterface;
use Magento\Framework\Phrase;

/**
 * Active-provider dropdown source for the admin config field.
 *
 * Options are built from the {@see PresetRegistry} (OIDC), then the {@see SamlPresetRegistry},
 * so the list grows as plugins are installed without this core knowing any IdP.
 * A SAML code already listed by OIDC is skipped (the resolver picks OIDC for it).
 */
class ActiveProvider implements OptionSourceInterface
{
    /**
     * @param PresetRegistry $presetRegistry
     * @param array<string,string|Phrase> $optionLabels Dropdown label overrides keyed by provider code.
     * @param SamlPresetRegistry|null $samlPresetRegistry null = OIDC options only
     */
    public function __construct(
        private readonly PresetRegistry $presetRegistry,
        private readonly array $optionLabels = [],
        private readonly ?SamlPresetRegistry $samlPresetRegistry = null
    ) {
    }

    /**
     * @inheritDoc
     *
     * @return array<int,array{value:string,label:Phrase}>
     */
    public function toOptionArray(): array
    {
        $options = [['value' => '', 'label' => __('-- Please Select --')]];
        $presets = $this->presetRegistry->getAll();
        if ($this->samlPresetRegistry !== null) {
            $presets += $this->samlPresetRegistry->getAll();
        }
        foreach ($presets as $preset) {
            $code = $preset->getCode();
            $label = $this->optionLabels[$code] ?? $preset->getLabel();
            $options[] = ['value' => $code, 'label' => $label instanceof Phrase ? $label : __($label)];
        }

        return $options;
    }
}
