<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Model\Config\Backend;

use DmLab\AdminSso\Model\Saml\Pem;
use DmLab\AdminSso\Model\Saml\SamlConfig;
use Magento\Framework\App\Cache\TypeListInterface;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\Config\Value;
use Magento\Framework\Data\Collection\AbstractDb;
use Magento\Framework\Exception\LocalizedException;
use Magento\Framework\Model\Context;
use Magento\Framework\Model\ResourceModel\AbstractResource;
use Magento\Framework\Registry;

/**
 * SAML SP certificate: a PEM X.509 certificate matching the kept private key, stored trimmed. Blank is saved empty.
 */
class SamlCertificate extends Value
{
    /**
     * @param Context $context
     * @param Registry $registry
     * @param ScopeConfigInterface $config
     * @param TypeListInterface $cacheTypeList
     * @param Pem $pem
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
        private readonly Pem $pem,
        private readonly SamlConfig $samlConfig,
        ?AbstractResource $resource = null,
        ?AbstractDb $resourceCollection = null,
        array $data = []
    ) {
        parent::__construct($context, $registry, $config, $cacheTypeList, $resource, $resourceCollection, $data);
    }

    /**
     * Validate the certificate before it is persisted.
     *
     * @return $this
     * @throws LocalizedException
     */
    public function beforeSave()
    {
        $value = trim((string)$this->getValue());
        if ($value !== '') {
            if (!$this->pem->isCertificate($value)) {
                throw new LocalizedException(__('SP certificate: not a valid PEM X.509 certificate.'));
            }
            $storedKey = $this->keepsStoredKey() ? $this->samlConfig->getSpPrivateKey() : null;
            if ($storedKey !== null && !$this->pem->keyMatchesCertificate($value, $storedKey)) {
                throw new LocalizedException(
                    __('SP certificate: does not match the stored SP private key; paste the matching key too.')
                );
            }
        }
        $this->setValue($value);

        return parent::beforeSave();
    }

    /**
     * Whether the stored key stays: its field is masked, or not posted at all (`config:set`).
     *
     * @return bool
     */
    private function keepsStoredKey(): bool
    {
        $key = $this->getFieldsetDataValue(SamlConfig::FIELD_SP_PRIVATE_KEY);

        return $key === null || preg_match('/^\*+$/', trim((string)$key)) === 1;
    }
}
