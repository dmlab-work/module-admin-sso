<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Controller\Adminhtml\Saml;

use DmLab\AdminSso\Model\AdminSessionCreator;
use DmLab\AdminSso\Model\RoleAssigner;
use DmLab\AdminSso\Model\Saml\AcsHandler;
use DmLab\AdminSso\Model\UserProvisioner;
use DmLab\SsoCore\Exception\SamlResponseException;
use Magento\Backend\App\Action\Context;
use Magento\Backend\Controller\Adminhtml\Auth;
use Magento\Backend\Model\UrlInterface as BackendUrlInterface;
use Magento\Backend\Model\View\Result\Redirect;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Escaper;
use Magento\Framework\Exception\LocalizedException;
use Psr\Log\LoggerInterface;

/**
 * SAML Assertion Consumer Service (HTTP-POST): verifies the response, provisions the admin and signs them in.
 *
 * Reachable before login (backend Auth controller). Success lands on the startup page, never on RelayState.
 */
class Acs extends Auth implements HttpPostActionInterface
{
    /**
     * @param Context $context
     * @param AcsHandler $acsHandler
     * @param UserProvisioner $userProvisioner
     * @param RoleAssigner $roleAssigner
     * @param AdminSessionCreator $adminSessionCreator
     * @param BackendUrlInterface $backendUrl
     * @param Escaper $escaper
     * @param LoggerInterface $logger
     */
    public function __construct(
        Context $context,
        private readonly AcsHandler $acsHandler,
        private readonly UserProvisioner $userProvisioner,
        private readonly RoleAssigner $roleAssigner,
        private readonly AdminSessionCreator $adminSessionCreator,
        private readonly BackendUrlInterface $backendUrl,
        private readonly Escaper $escaper,
        private readonly LoggerInterface $logger
    ) {
        parent::__construct($context);
    }

    /**
     * The IdP posts cross-site without a form key; the SAML request-state cookie binds the response instead.
     *
     * @return bool
     */
    public function _processUrlKeys()
    {
        return true;
    }

    /**
     * Sign the admin in from the posted SAML response, or return to the login page.
     *
     * @return Redirect
     */
    public function execute(): Redirect
    {
        $request = $this->getRequest();
        $samlResponse = $request->getParam('SAMLResponse');
        if (!is_string($samlResponse) || $samlResponse === '') {
            $this->messageManager->addErrorMessage(
                __('The SSO sign-in response was incomplete. Please try again.')
            );
            return $this->toLogin();
        }
        $relayState = $request->getParam('RelayState');

        try {
            $identity = $this->acsHandler->handle($samlResponse, is_string($relayState) ? $relayState : '');
            $roleId = $this->roleAssigner->resolve($identity);
            $user = $this->userProvisioner->provision($identity);
            $this->roleAssigner->assign($user, $roleId);
            $this->adminSessionCreator->create($user);
        } catch (SamlResponseException $e) {
            $this->logger->warning(sprintf(
                'Admin SSO: SAML response rejected: %s: %s',
                $e->getReason(),
                $e->getMessage()
            ));
            $this->messageManager->addErrorMessage(__(
                'The SAML sign-in was rejected (%1). Please try again or contact your administrator.',
                $this->escaper->escapeHtml($this->displayReason($e->getReason()))
            ));
            return $this->toLogin();
        } catch (LocalizedException $e) {
            $this->messageManager->addErrorMessage($e->getMessage());
            return $this->toLogin();
        } catch (\Throwable $e) {
            $this->logger->critical($e);
            $this->messageManager->addErrorMessage(
                __('Could not complete SSO sign-in. Please try again or contact your administrator.')
            );
            return $this->toLogin();
        }

        /** @var Redirect $result */
        $result = $this->resultRedirectFactory->create();
        $result->setPath($this->backendUrl->getStartupPageUrl());

        return $result;
    }

    /**
     * Reason code safe to show: a status reason comes from the (possibly unsigned) response itself.
     *
     * @param string $reason
     * @return string
     */
    private function displayReason(string $reason): string
    {
        return preg_match('/^[a-z_]{1,40}$/', $reason) === 1 ? $reason : 'invalid_response';
    }

    /**
     * Redirect back to the admin login page.
     *
     * @return Redirect
     */
    private function toLogin(): Redirect
    {
        /** @var Redirect $result */
        $result = $this->resultRedirectFactory->create();
        $result->setPath('adminhtml/auth/login');

        return $result;
    }
}
