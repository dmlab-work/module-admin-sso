<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Controller\Adminhtml\Saml;

use DmLab\AdminSso\Model\ActiveProviderResolver;
use DmLab\AdminSso\Model\Config;
use DmLab\AdminSso\Model\Saml\SpConfigProvider;
use DmLab\SsoCore\Model\Saml\SpMetadataBuilder;
use Magento\Backend\App\Action\Context;
use Magento\Backend\Controller\Adminhtml\Auth;
use Magento\Framework\App\Action\HttpGetActionInterface;
use Magento\Framework\Controller\Result\Raw;
use Magento\Framework\Controller\ResultFactory;
use Psr\Log\LoggerInterface;

/**
 * Public SP metadata (reachable before login) for IdPs that import the relying party from a URL.
 */
class Metadata extends Auth implements HttpGetActionInterface
{
    public const CONTENT_TYPE = 'application/samlmetadata+xml; charset=UTF-8';

    /**
     * @param Context $context
     * @param Config $config
     * @param ActiveProviderResolver $activeProviderResolver
     * @param SpConfigProvider $spConfigProvider
     * @param SpMetadataBuilder $metadataBuilder
     * @param LoggerInterface $logger
     */
    public function __construct(
        Context $context,
        private readonly Config $config,
        private readonly ActiveProviderResolver $activeProviderResolver,
        private readonly SpConfigProvider $spConfigProvider,
        private readonly SpMetadataBuilder $metadataBuilder,
        private readonly LoggerInterface $logger
    ) {
        parent::__construct($context);
    }

    /**
     * Public document; a logged-in admin opening the URL without a secret key must get it too.
     *
     * @return bool
     */
    public function _processUrlKeys()
    {
        return true;
    }

    /**
     * Render the SP metadata XML, 404 while SAML is not the active provider.
     *
     * @return Raw
     */
    public function execute(): Raw
    {
        /** @var Raw $result */
        $result = $this->resultFactory->create(ResultFactory::TYPE_RAW);
        $result->setHeader('Cache-Control', 'no-store', true);

        if (!$this->config->isEnabled() || $this->activeProviderResolver->getActiveSaml() === null) {
            $result->setHttpResponseCode(404);
            $result->setHeader('Content-Type', 'text/plain; charset=UTF-8', true);
            return $result->setContents('Not Found');
        }

        try {
            $xml = $this->metadataBuilder->build($this->spConfigProvider->get());
        } catch (\Throwable $e) {
            $this->logger->error('Admin SSO: SAML SP metadata unavailable: ' . $e->getMessage());
            $result->setHttpResponseCode(500);
            $result->setHeader('Content-Type', 'text/plain; charset=UTF-8', true);
            return $result->setContents('SAML SP metadata is unavailable; check the SAML configuration.');
        }

        $result->setHeader('Content-Type', self::CONTENT_TYPE, true);
        return $result->setContents($xml);
    }
}
