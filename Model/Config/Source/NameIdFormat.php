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
 * NameID formats the SP may request.
 */
class NameIdFormat implements OptionSourceInterface
{
    public const UNSPECIFIED = 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified';
    public const PERSISTENT = 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent';
    public const EMAIL_ADDRESS = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';

    /**
     * @inheritDoc
     *
     * @return array<int,array{value:string,label:Phrase}>
     */
    public function toOptionArray(): array
    {
        return [
            ['value' => self::UNSPECIFIED, 'label' => __('Unspecified')],
            ['value' => self::PERSISTENT, 'label' => __('Persistent (recommended)')],
            ['value' => self::EMAIL_ADDRESS, 'label' => __('Email address')],
        ];
    }
}
