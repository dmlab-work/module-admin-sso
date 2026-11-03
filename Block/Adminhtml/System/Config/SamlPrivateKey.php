<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Block\Adminhtml\System\Config;

use DmLab\AdminSso\Model\Config\Backend\SamlPrivateKey as Backend;
use Magento\Config\Block\System\Config\Form\Field;
use Magento\Framework\Data\Form\Element\AbstractElement;

/**
 * Renders a stored SP private key as the mask.
 *
 * The config form skips `afterLoad()` for encrypted (`ProcessorInterface`) backend models, so the mask is applied here.
 */
class SamlPrivateKey extends Field
{
    /**
     * Mask any stored value; the backend model keeps the stored key when the mask is posted back.
     *
     * @param AbstractElement $element
     * @return string
     */
    protected function _getElementHtml(AbstractElement $element)
    {
        if ((string)$element->getValue() !== '') {
            $element->setValue(Backend::MASK);
        }

        return parent::_getElementHtml($element);
    }
}
