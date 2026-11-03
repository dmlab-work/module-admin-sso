<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Test\Unit\Controller\Adminhtml\Saml;

use DmLab\AdminSso\Controller\Adminhtml\Saml\Acs;
use DmLab\AdminSso\Model\AdminSessionCreator;
use DmLab\AdminSso\Model\RoleAssigner;
use DmLab\AdminSso\Model\Saml\AcsHandler;
use DmLab\AdminSso\Model\UserProvisioner;
use DmLab\SsoCore\Exception\SamlResponseException;
use DmLab\SsoCore\Model\Data\Identity;
use Magento\Backend\App\Action\Context;
use Magento\Backend\Model\UrlInterface as BackendUrlInterface;
use Magento\Backend\Model\View\Result\Redirect;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\Controller\Result\RedirectFactory;
use Magento\Framework\Escaper;
use Magento\Framework\Exception\LocalizedException;
use Magento\Framework\Message\ManagerInterface;
use Magento\User\Model\User;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\MockObject\Stub;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;

#[AllowMockObjectsWithoutExpectations]
class AcsTest extends TestCase
{
    /** @var Redirect&MockObject */
    private $redirect;

    /** @var RequestInterface&Stub */
    private $request;

    /** @var ManagerInterface&MockObject */
    private $messageManager;

    /** @var LoggerInterface&MockObject */
    private $logger;

    /** @var AcsHandler&MockObject */
    private $handler;

    /** @var UserProvisioner&MockObject */
    private $userProvisioner;

    /** @var RoleAssigner&MockObject */
    private $roleAssigner;

    /** @var AdminSessionCreator&MockObject */
    private $sessionCreator;

    /** @var Acs */
    private Acs $controller;

    protected function setUp(): void
    {
        $this->redirect = $this->createMock(Redirect::class);
        $redirectFactory = $this->createStub(RedirectFactory::class);
        $redirectFactory->method('create')->willReturn($this->redirect);

        $this->request = $this->createStub(RequestInterface::class);
        $this->messageManager = $this->createMock(ManagerInterface::class);
        $this->logger = $this->createMock(LoggerInterface::class);
        $this->handler = $this->createMock(AcsHandler::class);
        $this->userProvisioner = $this->createMock(UserProvisioner::class);
        $this->roleAssigner = $this->createMock(RoleAssigner::class);
        $this->sessionCreator = $this->createMock(AdminSessionCreator::class);
        $backendUrl = $this->createStub(BackendUrlInterface::class);
        $backendUrl->method('getStartupPageUrl')->willReturn('adminhtml/dashboard');

        $escaper = $this->createStub(Escaper::class);
        $escaper->method('escapeHtml')
            ->willReturnCallback(static fn($value): string => htmlspecialchars((string)$value));

        $context = $this->createStub(Context::class);
        $context->method('getResultRedirectFactory')->willReturn($redirectFactory);
        $context->method('getMessageManager')->willReturn($this->messageManager);
        $context->method('getRequest')->willReturn($this->request);

        $this->controller = new Acs(
            $context,
            $this->handler,
            $this->userProvisioner,
            $this->roleAssigner,
            $this->sessionCreator,
            $backendUrl,
            $escaper,
            $this->logger
        );
    }

    /**
     * @param array<string,mixed> $params
     */
    private function withParams(array $params): void
    {
        $this->request->method('getParam')->willReturnCallback(
            static fn(string $name) => $params[$name] ?? null
        );
    }

    private function expectLoginRedirect(): void
    {
        $this->redirect->expects(self::once())->method('setPath')->with('adminhtml/auth/login');
        $this->userProvisioner->expects(self::never())->method('provision');
        $this->roleAssigner->expects(self::never())->method('assign');
        $this->sessionCreator->expects(self::never())->method('create');
    }

    public function testIsPostOnlyAndSkipsFormKey(): void
    {
        self::assertInstanceOf(HttpPostActionInterface::class, $this->controller);
        self::assertTrue($this->controller->_processUrlKeys());
    }

    public function testSignsInAndRedirectsToStartupPage(): void
    {
        // RelayState is never used as a redirect target.
        $this->withParams(['SAMLResponse' => 'resp', 'RelayState' => 'https://evil.example/']);
        $identity = new Identity('name-id', 'u@example.com', 'U', ['admins'], false, 'https://idp.example');
        $user = $this->createStub(User::class);
        $calls = [];

        $this->handler->expects(self::once())->method('handle')
            ->with('resp', 'https://evil.example/')
            ->willReturn($identity);
        $this->roleAssigner->expects(self::once())->method('resolve')->with($identity)
            ->willReturnCallback(function () use (&$calls): string {
                $calls[] = 'resolve';
                return '5';
            });
        $this->userProvisioner->expects(self::once())->method('provision')->with($identity)
            ->willReturnCallback(function () use (&$calls, $user): User {
                $calls[] = 'provision';
                return $user;
            });
        $this->roleAssigner->expects(self::once())->method('assign')->with($user, '5')
            ->willReturnCallback(function () use (&$calls): void {
                $calls[] = 'assign';
            });
        // No claims and no ID token: Magento 2FA applies and no IdP logout session is stored.
        $this->sessionCreator->expects(self::once())->method('create')->with($user, [], '', '')
            ->willReturnCallback(function () use (&$calls): void {
                $calls[] = 'create';
            });

        $this->redirect->expects(self::once())->method('setPath')->with('adminhtml/dashboard');
        $this->redirect->expects(self::never())->method('setUrl');
        $this->messageManager->expects(self::never())->method('addErrorMessage');

        self::assertSame($this->redirect, $this->controller->execute());
        self::assertSame(['resolve', 'provision', 'assign', 'create'], $calls);
    }

    public function testMissingRelayStatePassesEmptyString(): void
    {
        $this->withParams(['SAMLResponse' => 'resp']);
        $this->expectLoginRedirect();
        $this->handler->expects(self::once())->method('handle')->with('resp', '')
            ->willThrowException(new LocalizedException(__('Admin SSO is disabled.')));
        $this->messageManager->expects(self::once())->method('addErrorMessage')->with('Admin SSO is disabled.');

        $this->controller->execute();
    }

    public function testMissingResponseRedirectsToLogin(): void
    {
        $this->withParams(['RelayState' => 'rs']);
        $this->expectLoginRedirect();
        $this->handler->expects(self::never())->method('handle');
        $this->messageManager->expects(self::once())->method('addErrorMessage')
            ->with('The SSO sign-in response was incomplete. Please try again.');

        self::assertSame($this->redirect, $this->controller->execute());
    }

    public function testArrayResponseRedirectsToLogin(): void
    {
        $this->withParams(['SAMLResponse' => ['resp'], 'RelayState' => 'rs']);
        $this->expectLoginRedirect();
        $this->handler->expects(self::never())->method('handle');
        $this->messageManager->expects(self::once())->method('addErrorMessage')
            ->with('The SSO sign-in response was incomplete. Please try again.');

        self::assertSame($this->redirect, $this->controller->execute());
    }

    public function testRejectedResponseLogsAndShowsReason(): void
    {
        $this->withParams(['SAMLResponse' => 'resp', 'RelayState' => 'rs']);
        $this->expectLoginRedirect();
        $this->handler->method('handle')
            ->willThrowException(new SamlResponseException('missing_signature', 'No signature found.'));

        $this->logger->expects(self::once())->method('warning')
            ->with('Admin SSO: SAML response rejected: missing_signature: No signature found.');
        $this->logger->expects(self::never())->method('critical');
        $this->messageManager->expects(self::once())->method('addErrorMessage')
            ->with('The SAML sign-in was rejected (missing_signature). '
                . 'Please try again or contact your administrator.');

        self::assertSame($this->redirect, $this->controller->execute());
    }

    public function testResponseControlledReasonTextIsNotShown(): void
    {
        // A non-success StatusCode is reported before any signature check, so its text is attacker-chosen.
        $this->withParams(['SAMLResponse' => 'resp', 'RelayState' => 'rs']);
        $this->expectLoginRedirect();
        $this->handler->method('handle')
            ->willThrowException(new SamlResponseException('status_call support at evil.example', 'Status.'));

        $this->logger->expects(self::once())->method('warning')
            ->with('Admin SSO: SAML response rejected: status_call support at evil.example: Status.');
        $this->messageManager->expects(self::once())->method('addErrorMessage')
            ->with('The SAML sign-in was rejected (invalid_response). '
                . 'Please try again or contact your administrator.');

        self::assertSame($this->redirect, $this->controller->execute());
    }

    public function testUnmappedRoleCreatesNoAdmin(): void
    {
        $this->withParams(['SAMLResponse' => 'resp', 'RelayState' => 'rs']);
        $this->expectLoginRedirect();
        $this->handler->method('handle')->willReturn(new Identity('name-id', null, null, ['eng']));
        $this->roleAssigner->expects(self::once())->method('resolve')->willThrowException(new LocalizedException(
            __('No admin role is mapped for your identity provider groups. Contact your administrator.')
        ));
        $this->messageManager->expects(self::once())->method('addErrorMessage')
            ->with('No admin role is mapped for your identity provider groups. Contact your administrator.');

        self::assertSame($this->redirect, $this->controller->execute());
    }

    public function testProvisionerRefusalShowsMessage(): void
    {
        $this->withParams(['SAMLResponse' => 'resp', 'RelayState' => 'rs']);
        $identity = new Identity('name-id', null, null, ['admins']);
        $this->handler->method('handle')->willReturn($identity);
        $this->roleAssigner->method('resolve')->willReturn('5');
        $this->userProvisioner->expects(self::once())->method('provision')->with($identity)
            ->willThrowException(new LocalizedException(
                __('The identity provider did not release an email address required to create an admin user.')
            ));
        $this->roleAssigner->expects(self::never())->method('assign');
        $this->sessionCreator->expects(self::never())->method('create');
        $this->redirect->expects(self::once())->method('setPath')->with('adminhtml/auth/login');
        $this->logger->expects(self::never())->method('critical');
        $this->messageManager->expects(self::once())->method('addErrorMessage')
            ->with('The identity provider did not release an email address required to create an admin user.');

        self::assertSame($this->redirect, $this->controller->execute());
    }

    public function testUnexpectedErrorIsLoggedWithGenericMessage(): void
    {
        $this->withParams(['SAMLResponse' => 'resp', 'RelayState' => 'rs']);
        $this->expectLoginRedirect();
        $error = new \RuntimeException('db down');
        $this->handler->method('handle')->willThrowException($error);
        $this->logger->expects(self::once())->method('critical')->with($error);
        $this->messageManager->expects(self::once())->method('addErrorMessage')
            ->with('Could not complete SSO sign-in. Please try again or contact your administrator.');

        self::assertSame($this->redirect, $this->controller->execute());
    }
}
