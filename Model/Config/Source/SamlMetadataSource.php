<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Model\Config\Source;

use Magento\Framework\Data\OptionSourceInterface;
use Magento\Framework\Phrase;

/**
 * Where the SAML IdP metadata comes from.
 */
class SamlMetadataSource implements OptionSourceInterface
{
    public const URL = 'url';
    public const XML = 'xml';

    /**
     * @inheritDoc
     *
     * @return array<int,array{value:string,label:Phrase}>
     */
    public function toOptionArray(): array
    {
        return [
            ['value' => self::URL, 'label' => __('Metadata URL')],
            ['value' => self::XML, 'label' => __('Pasted XML')],
        ];
    }
}
