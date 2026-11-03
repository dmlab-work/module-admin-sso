<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Model\Config\Backend;

use DmLab\AdminSso\Model\Saml\SamlConfig;
use DmLab\SsoCore\Exception\SamlMetadataException;
use DmLab\SsoCore\Model\Saml\IdpMetadataParser;
use Magento\Framework\App\Cache\TypeListInterface;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\Config\Value;
use Magento\Framework\Data\Collection\AbstractDb;
use Magento\Framework\Exception\LocalizedException;
use Magento\Framework\Model\Context;
use Magento\Framework\Model\ResourceModel\AbstractResource;
use Magento\Framework\Registry;

/**
 * Pasted SAML IdP metadata: must parse (for the IdP Entity ID, if set). Stored trimmed.
 */
class SamlMetadataXml extends Value
{
    /**
     * @param Context $context
     * @param Registry $registry
     * @param ScopeConfigInterface $config
     * @param TypeListInterface $cacheTypeList
     * @param IdpMetadataParser $parser
     * @param SamlConfig $samlConfig
     * @param AbstractResource|null $resource
     * @param AbstractDb|null $resourceCollection
     * @param array $data
     */
    public function __construct(
        Context $context,
        Registry $registry,
        ScopeConfigInterface $config,
        TypeListInterface $cacheTypeList,
        private readonly IdpMetadataParser $parser,
        private readonly SamlConfig $samlConfig,
        ?AbstractResource $resource = null,
        ?AbstractDb $resourceCollection = null,
        array $data = []
    ) {
        parent::__construct($context, $registry, $config, $cacheTypeList, $resource, $resourceCollection, $data);
    }

    /**
     * Parse the metadata before it is persisted.
     *
     * @return $this
     * @throws LocalizedException
     */
    public function beforeSave()
    {
        $value = trim((string)$this->getValue());
        if ($value !== '') {
            $entityId = trim((string)(
                $this->getFieldsetDataValue(SamlConfig::FIELD_IDP_ENTITY_ID) ?? $this->samlConfig->getIdpEntityId()
            ));
            try {
                $this->parser->parse($value, $entityId === '' ? null : $entityId);
            } catch (SamlMetadataException $e) {
                throw new LocalizedException(__('IdP metadata XML: %1', $e->getMessage()), $e);
            }
        }
        $this->setValue($value);

        return parent::beforeSave();
    }
}
