<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Test\Unit\Controller\Adminhtml\Sso;

use DmLab\AdminSso\Controller\Adminhtml\Sso\Start;
use DmLab\AdminSso\Model\ActiveProviderResolver;
use DmLab\AdminSso\Model\Oidc\AuthorizationStarter;
use DmLab\AdminSso\Model\Saml\LoginStarter;
use Magento\Backend\App\Action\Context;
use Magento\Backend\Model\View\Result\Redirect;
use Magento\Framework\Controller\Result\RedirectFactory;
use Magento\Framework\Exception\LocalizedException;
use Magento\Framework\Message\ManagerInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\MockObject\Stub;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;

class StartTest extends TestCase
{
    /** @var Redirect&MockObject */
    private $redirect;

    /** @var ManagerInterface&MockObject */
    private $messageManager;

    /** @var LoggerInterface&MockObject */
    private $logger;

    /** @var AuthorizationStarter&Stub */
    private $starter;

    /** @var Start */
    private Start $controller;

    /** @var Context&Stub */
    private $context;

    protected function setUp(): void
    {
        $this->redirect = $this->createMock(Redirect::class);

        $redirectFactory = $this->createStub(RedirectFactory::class);
        $redirectFactory->method('create')->willReturn($this->redirect);

        $this->messageManager = $this->createMock(ManagerInterface::class);
        $this->logger = $this->createMock(LoggerInterface::class);
        $this->starter = $this->createStub(AuthorizationStarter::class);

        $this->context = $this->createStub(Context::class);
        $this->context->method('getResultRedirectFactory')->willReturn($redirectFactory);
        $this->context->method('getMessageManager')->willReturn($this->messageManager);

        $this->controller = new Start($this->context, $this->starter, $this->logger);
    }

    /**
     * Controller wired for SAML, with the given active protocol.
     *
     * @param string|null $protocol
     * @param LoginStarter|null $samlStarter
     * @param AuthorizationStarter|null $oidcStarter
     */
    private function samlController(
        ?string $protocol,
        ?LoginStarter $samlStarter,
        ?AuthorizationStarter $oidcStarter = null
    ): Start {
        $resolver = $this->createStub(ActiveProviderResolver::class);
        $resolver->method('getActiveProtocol')->willReturn($protocol);

        return new Start($this->context, $oidcStarter ?? $this->starter, $this->logger, $resolver, $samlStarter);
    }

    private function expectLoginPage(): void
    {
        $this->redirect->expects(self::never())->method('setUrl');
        $this->redirect->expects(self::once())
            ->method('setPath')
            ->with('adminhtml/auth/login')
            ->willReturnSelf();
    }

    public function testSamlProtocolDispatchesToSamlStarter(): void
    {
        $saml = $this->createMock(LoginStarter::class);
        $saml->expects(self::once())->method('start')->willReturn('https://idp.example/sso?SAMLRequest=abc');
        $oidc = $this->createMock(AuthorizationStarter::class);
        $oidc->expects(self::never())->method('start');

        $this->redirect->expects(self::once())
            ->method('setUrl')
            ->with('https://idp.example/sso?SAMLRequest=abc')
            ->willReturnSelf();
        $this->messageManager->expects(self::never())->method('addErrorMessage');
        $this->logger->expects(self::never())->method('critical');

        self::assertSame(
            $this->redirect,
            $this->samlController(ActiveProviderResolver::PROTOCOL_SAML, $saml, $oidc)->execute()
        );
    }

    /**
     * @return array<string,array{0:?string}>
     */
    public static function nonSamlProtocols(): array
    {
        return ['oidc' => [ActiveProviderResolver::PROTOCOL_OIDC], 'none' => [null]];
    }

    #[DataProvider('nonSamlProtocols')]
    public function testNonSamlProtocolKeepsOidcStarter(?string $protocol): void
    {
        $saml = $this->createMock(LoginStarter::class);
        $saml->expects(self::never())->method('start');
        $oidc = $this->createMock(AuthorizationStarter::class);
        $oidc->expects(self::once())->method('start')->willReturn('https://idp.example/authorize');

        $this->redirect->expects(self::once())
            ->method('setUrl')
            ->with('https://idp.example/authorize')
            ->willReturnSelf();
        $this->messageManager->expects(self::never())->method('addErrorMessage');
        $this->logger->expects(self::never())->method('critical');

        self::assertSame($this->redirect, $this->samlController($protocol, $saml, $oidc)->execute());
    }

    public function testSamlLocalizedErrorReturnsToLoginWithMessage(): void
    {
        $saml = $this->createStub(LoginStarter::class);
        $saml->method('start')->willThrowException(new LocalizedException(__('SAML is misconfigured: %1', 'x')));

        $this->messageManager->expects(self::once())
            ->method('addErrorMessage')
            ->with('SAML is misconfigured: x');
        $this->logger->expects(self::never())->method('critical');
        $this->expectLoginPage();

        self::assertSame(
            $this->redirect,
            $this->samlController(ActiveProviderResolver::PROTOCOL_SAML, $saml)->execute()
        );
    }

    public function testSamlUnexpectedErrorIsLoggedAndReturnsToLogin(): void
    {
        $error = new \RuntimeException('bad settings');
        $saml = $this->createStub(LoginStarter::class);
        $saml->method('start')->willThrowException($error);

        $this->logger->expects(self::once())->method('critical')->with($error);
        $this->messageManager->expects(self::once())->method('addErrorMessage');
        $this->expectLoginPage();

        self::assertSame(
            $this->redirect,
            $this->samlController(ActiveProviderResolver::PROTOCOL_SAML, $saml)->execute()
        );
    }

    public function testSamlActiveWithoutSamlStarterReturnsToLogin(): void
    {
        $oidc = $this->createMock(AuthorizationStarter::class);
        $oidc->expects(self::never())->method('start');

        $this->messageManager->expects(self::once())
            ->method('addErrorMessage')
            ->with('SAML sign-in is not available.');
        $this->logger->expects(self::never())->method('critical');
        $this->expectLoginPage();

        self::assertSame(
            $this->redirect,
            $this->samlController(ActiveProviderResolver::PROTOCOL_SAML, null, $oidc)->execute()
        );
    }

    public function testRedirectsToIdpUrl(): void
    {
        $this->starter->method('start')->willReturn('https://idp.example/authorize?state=abc');

        $this->redirect->expects(self::once())
            ->method('setUrl')
            ->with('https://idp.example/authorize?state=abc')
            ->willReturnSelf();
        $this->redirect->expects(self::never())->method('setPath');
        $this->messageManager->expects(self::never())->method('addErrorMessage');
        $this->logger->expects(self::never())->method('critical');

        self::assertSame($this->redirect, $this->controller->execute());
    }

    public function testRedirectsBackToLoginOnLocalizedError(): void
    {
        $this->starter->method('start')
            ->willThrowException(new LocalizedException(__('Admin SSO is disabled.')));

        $this->messageManager->expects(self::once())
            ->method('addErrorMessage')
            ->with('Admin SSO is disabled.');
        $this->redirect->expects(self::never())->method('setUrl');
        $this->redirect->expects(self::once())
            ->method('setPath')
            ->with('adminhtml/auth/login')
            ->willReturnSelf();
        $this->logger->expects(self::never())->method('critical');

        self::assertSame($this->redirect, $this->controller->execute());
    }

    public function testRedirectsBackToLoginAndLogsOnUnexpectedError(): void
    {
        $error = new \RuntimeException('discovery down');
        $this->starter->method('start')->willThrowException($error);

        $this->logger->expects(self::once())->method('critical')->with($error);
        $this->messageManager->expects(self::once())->method('addErrorMessage');
        $this->redirect->expects(self::never())->method('setUrl');
        $this->redirect->expects(self::once())
            ->method('setPath')
            ->with('adminhtml/auth/login')
            ->willReturnSelf();

        self::assertSame($this->redirect, $this->controller->execute());
    }
}
