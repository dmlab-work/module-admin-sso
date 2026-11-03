<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Model\Config\Backend;

use DmLab\AdminSso\Model\Saml\Pem;
use DmLab\AdminSso\Model\Saml\SamlConfig;
use Magento\Config\Model\Config\Backend\Encrypted;
use Magento\Framework\App\Cache\TypeListInterface;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\Data\Collection\AbstractDb;
use Magento\Framework\Encryption\EncryptorInterface;
use Magento\Framework\Exception\LocalizedException;
use Magento\Framework\Model\Context;
use Magento\Framework\Model\ResourceModel\AbstractResource;
use Magento\Framework\Registry;

/**
 * SAML SP private key: encrypted, never rendered (a stored key shows as `******`), must match the SP certificate.
 */
class SamlPrivateKey extends Encrypted
{
    public const MASK = '******';

    /**
     * @param Context $context
     * @param Registry $registry
     * @param ScopeConfigInterface $config
     * @param TypeListInterface $cacheTypeList
     * @param EncryptorInterface $encryptor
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
        EncryptorInterface $encryptor,
        private readonly Pem $pem,
        private readonly SamlConfig $samlConfig,
        ?AbstractResource $resource = null,
        ?AbstractDb $resourceCollection = null,
        array $data = []
    ) {
        parent::__construct(
            $context,
            $registry,
            $config,
            $cacheTypeList,
            $encryptor,
            $resource,
            $resourceCollection,
            $data
        );
    }

    /**
     * Mask a stored key instead of decrypting it (the config form masks via the field's frontend model).
     *
     * @return void
     */
    protected function _afterLoad()
    {
        $this->setValue((string)$this->getValue() === '' ? '' : self::MASK);
    }

    /**
     * Keep (mask), clear (blank) or validate and encrypt the submitted key.
     *
     * @return void
     * @throws LocalizedException
     */
    public function beforeSave()
    {
        $value = trim((string)$this->getValue());
        if ($value !== '' && !preg_match('/^\*+$/', $value)) {
            if (!$this->pem->isPrivateKey($value)) {
                throw new LocalizedException(__('SP private key: not a valid unencrypted PEM private key.'));
            }
            $certificate = trim((string)(
                $this->getFieldsetDataValue(SamlConfig::FIELD_SP_CERTIFICATE) ?? $this->samlConfig->getSpCertificate()
            ));
            if ($certificate === '') {
                throw new LocalizedException(__('SP private key: the SP certificate is required.'));
            }
            if (!$this->pem->keyMatchesCertificate($certificate, $value)) {
                throw new LocalizedException(__('SP private key: does not match the SP certificate.'));
            }
        }
        $this->setValue($value);
        parent::beforeSave();
    }
}
