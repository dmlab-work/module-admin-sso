<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Block\Adminhtml\System\Config;

use DmLab\AdminSso\Model\Saml\SamlConfig;
use DmLab\AdminSso\Model\Saml\SamlEndpoints as Endpoints;
use Magento\Backend\Block\Template\Context;
use Magento\Config\Block\System\Config\Form\Field;
use Magento\Framework\Data\Form\Element\AbstractElement;
use Magento\Framework\View\Helper\SecureHtmlRenderer;

/**
 * Read-only SP values to copy into the IdP: ACS URL, effective SP entity ID, metadata URL.
 */
class SamlEndpoints extends Field
{
    /**
     * @param Context $context
     * @param Endpoints $endpoints
     * @param SamlConfig $samlConfig
     * @param array $data
     * @param SecureHtmlRenderer|null $secureRenderer
     */
    public function __construct(
        Context $context,
        private readonly Endpoints $endpoints,
        private readonly SamlConfig $samlConfig,
        array $data = [],
        ?SecureHtmlRenderer $secureRenderer = null
    ) {
        parent::__construct($context, $data, $secureRenderer);
    }

    /**
     * Display-only row: no scope label, no inherit checkbox.
     *
     * @param AbstractElement $element
     * @return string
     */
    public function render(AbstractElement $element)
    {
        $element->unsetData('scope');
        $element->unsetData('can_use_website_value');
        $element->unsetData('can_use_default_value');

        return parent::render($element);
    }

    /**
     * Endpoint list instead of an input, so nothing is posted or saved.
     *
     * @param AbstractElement $element
     * @return string
     * @SuppressWarnings(PHPMD.UnusedFormalParameter)
     */
    protected function _getElementHtml(AbstractElement $element)
    {
        $metadataUrl = $this->endpoints->getMetadataUrl();
        $rows = [
            (string)__('ACS URL (Reply URL)') => $this->endpoints->getAcsUrl(),
            (string)__('SP Entity ID (Audience)') => $this->samlConfig->getSpEntityId() ?? $metadataUrl,
            (string)__('SP Metadata URL') => $metadataUrl,
        ];

        $html = '<dl class="dmlab-admin-sso-saml-endpoints">';
        foreach ($rows as $label => $value) {
            $html .= '<dt>' . $this->_escaper->escapeHtml($label) . '</dt>'
                . '<dd><code>' . $this->_escaper->escapeHtml($value) . '</code></dd>';
        }

        return $html . '</dl>';
    }
}
