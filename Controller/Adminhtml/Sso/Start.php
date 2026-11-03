<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Controller\Adminhtml\Sso;

use DmLab\AdminSso\Model\ActiveProviderResolver;
use DmLab\AdminSso\Model\Oidc\AuthorizationStarter;
use DmLab\AdminSso\Model\Saml\LoginStarter;
use Magento\Backend\App\Action\Context;
use Magento\Backend\Controller\Adminhtml\Auth;
use Magento\Backend\Model\View\Result\Redirect;
use Magento\Framework\App\Action\HttpGetActionInterface;
use Magento\Framework\Exception\LocalizedException;
use Psr\Log\LoggerInterface;

/**
 * Starts the admin SSO login: redirects the browser to the IdP URL built by
 * {@see AuthorizationStarter} (OIDC) or {@see LoginStarter} (SAML), per the active protocol.
 *
 * Extends the backend Auth controller so it is reachable before login (no ACL).
 * When SSO is disabled or misconfigured the starter throws and the user is sent
 * back to the native admin login with an error message, so the login page is
 * never left in a broken state.
 */
class Start extends Auth implements HttpGetActionInterface
{
    /**
     * @param Context $context
     * @param AuthorizationStarter $authorizationStarter
     * @param LoggerInterface $logger
     * @param ActiveProviderResolver|null $activeProviderResolver null = OIDC only
     * @param LoginStarter|null $samlLoginStarter null = SAML sign-in unavailable
     */
    public function __construct(
        Context $context,
        private readonly AuthorizationStarter $authorizationStarter,
        private readonly LoggerInterface $logger,
        private readonly ?ActiveProviderResolver $activeProviderResolver = null,
        private readonly ?LoginStarter $samlLoginStarter = null
    ) {
        parent::__construct($context);
    }

    /**
     * Redirect to the IdP, or back to the admin login on failure.
     *
     * @return Redirect
     */
    public function execute(): Redirect
    {
        /** @var Redirect $result */
        $result = $this->resultRedirectFactory->create();

        try {
            return $result->setUrl($this->startUrl());
        } catch (LocalizedException $e) {
            $this->messageManager->addErrorMessage($e->getMessage());
        } catch (\Throwable $e) {
            $this->logger->critical($e);
            $this->messageManager->addErrorMessage(
                __('Could not start SSO sign-in. Please try again or contact your administrator.')
            );
        }

        return $result->setPath('adminhtml/auth/login');
    }

    /**
     * IdP URL from the starter matching the active protocol.
     *
     * @throws LocalizedException
     */
    private function startUrl(): string
    {
        if ($this->activeProviderResolver?->getActiveProtocol() !== ActiveProviderResolver::PROTOCOL_SAML) {
            return $this->authorizationStarter->start();
        }
        if ($this->samlLoginStarter === null) {
            throw new LocalizedException(__('SAML sign-in is not available.'));
        }

        return $this->samlLoginStarter->start();
    }
}
