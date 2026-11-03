<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Model\Config\Backend;

use Magento\Framework\App\Config\Value;
use Magento\Framework\Exception\LocalizedException;

/**
 * SAML IdP metadata URL: absolute https with a host; a query is allowed (Entra `?appid=`). Blank is saved empty.
 */
class SamlMetadataUrl extends Value
{
    /**
     * Validate and trim the URL before it is persisted.
     *
     * @return $this
     * @throws LocalizedException
     */
    public function beforeSave()
    {
        $value = trim((string)$this->getValue());
        if ($value !== '') {
            $parts = parse_url($value); // phpcs:ignore Magento2.Functions.DiscouragedFunction
            if (!is_array($parts)
                || strtolower($parts['scheme'] ?? '') !== 'https'
                || ($parts['host'] ?? '') === ''
                || preg_match('/\s/', $value)
            ) {
                throw new LocalizedException(__('IdP metadata URL: must be an absolute https URL.'));
            }
            if (isset($parts['fragment']) || isset($parts['user']) || isset($parts['pass'])) {
                throw new LocalizedException(__('IdP metadata URL: must not contain a fragment or credentials.'));
            }
        }
        $this->setValue($value);

        return parent::beforeSave();
    }
}
