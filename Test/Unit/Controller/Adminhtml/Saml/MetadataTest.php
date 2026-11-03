<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Test\Unit\Controller\Adminhtml\Saml;

use DmLab\AdminSso\Api\SamlPresetInterface;
use DmLab\AdminSso\Controller\Adminhtml\Saml\Metadata;
use DmLab\AdminSso\Model\ActiveProviderResolver;
use DmLab\AdminSso\Model\Config;
use DmLab\AdminSso\Model\Saml\SpConfigProvider;
use DmLab\SsoCore\Model\Saml\SpConfig;
use DmLab\SsoCore\Model\Saml\SpMetadataBuilder;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpGetActionInterface;
use Magento\Framework\App\Response\HttpInterface;
use Magento\Framework\Controller\Result\Raw;
use Magento\Framework\Controller\ResultFactory;
use Magento\Framework\Exception\LocalizedException;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;

#[AllowMockObjectsWithoutExpectations]
class MetadataTest extends TestCase
{
    /** @var SpConfigProvider&MockObject */
    private $spConfigProvider;

    /** @var SpMetadataBuilder&MockObject */
    private $builder;

    /** @var LoggerInterface&MockObject */
    private $logger;

    protected function setUp(): void
    {
        $this->spConfigProvider = $this->createMock(SpConfigProvider::class);
        $this->builder = $this->createMock(SpMetadataBuilder::class);
        $this->logger = $this->createMock(LoggerInterface::class);
    }

    private function controller(bool $enabled, bool $samlActive): Metadata
    {
        $resultFactory = $this->createStub(ResultFactory::class);
        $resultFactory->method('create')->willReturnCallback(
            static fn (string $type) => $type === ResultFactory::TYPE_RAW ? new Raw() : null
        );
        $context = $this->createStub(Context::class);
        $context->method('getResultFactory')->willReturn($resultFactory);

        $config = $this->createStub(Config::class);
        $config->method('isEnabled')->willReturn($enabled);
        $resolver = $this->createStub(ActiveProviderResolver::class);
        $resolver->method('getActiveSaml')
            ->willReturn($samlActive ? $this->createStub(SamlPresetInterface::class) : null);

        return new Metadata($context, $config, $resolver, $this->spConfigProvider, $this->builder, $this->logger);
    }

    /**
     * @return array{code:int|null,headers:array<string,string>,body:string|null}
     */
    private function render(Raw $result): array
    {
        $rendered = ['code' => null, 'headers' => [], 'body' => null];
        $response = $this->createStub(HttpInterface::class);
        $response->method('setHttpResponseCode')->willReturnCallback(
            function ($code) use (&$rendered, $response) {
                $rendered['code'] = $code;
                return $response;
            }
        );
        $response->method('setHeader')->willReturnCallback(
            function ($name, $value) use (&$rendered, $response) {
                $rendered['headers'][$name] = $value;
                return $response;
            }
        );
        $response->method('setBody')->willReturnCallback(
            function ($body) use (&$rendered, $response) {
                $rendered['body'] = $body;
                return $response;
            }
        );
        $result->renderResult($response);

        return $rendered;
    }

    public function testIsGetOnlyAndSkipsSecretKey(): void
    {
        $controller = $this->controller(true, true);

        self::assertInstanceOf(HttpGetActionInterface::class, $controller);
        self::assertTrue($controller->_processUrlKeys());
    }

    public function testRendersSpMetadataXml(): void
    {
        $sp = $this->createStub(SpConfig::class);
        $this->spConfigProvider->method('get')->willReturn($sp);
        $this->builder->expects(self::once())->method('build')->with($sp)->willReturn('<md:EntityDescriptor/>');

        $rendered = $this->render($this->controller(true, true)->execute());

        self::assertNull($rendered['code']);
        self::assertSame('application/samlmetadata+xml; charset=UTF-8', $rendered['headers']['Content-Type']);
        self::assertSame('no-store', $rendered['headers']['Cache-Control']);
        self::assertSame('<md:EntityDescriptor/>', $rendered['body']);
    }

    /**
     * @return array<string,array{0:bool,1:bool}>
     */
    public static function inactiveProvider(): array
    {
        return ['SSO disabled' => [false, true], 'OIDC or no provider active' => [true, false]];
    }

    #[DataProvider('inactiveProvider')]
    public function testNotFoundWhenSamlIsNotActive(bool $enabled, bool $samlActive): void
    {
        $this->spConfigProvider->expects(self::never())->method('get');
        $this->builder->expects(self::never())->method('build');

        $rendered = $this->render($this->controller($enabled, $samlActive)->execute());

        self::assertSame(404, $rendered['code']);
        self::assertStringStartsWith('text/plain', $rendered['headers']['Content-Type']);
        self::assertStringNotContainsString('<', (string)$rendered['body']);
    }

    /**
     * @return array<string,array{0:\Throwable,1:bool}>
     */
    public static function failureProvider(): array
    {
        return [
            'invalid SP config' => [new LocalizedException(__('SAML is misconfigured: bad cert')), true],
            'builder failure' => [new \RuntimeException('SAML SP metadata is invalid: bad cert'), false],
        ];
    }

    #[DataProvider('failureProvider')]
    public function testServerErrorWhenMisconfigured(\Throwable $error, bool $fromProvider): void
    {
        if ($fromProvider) {
            $this->spConfigProvider->method('get')->willThrowException($error);
        } else {
            $this->spConfigProvider->method('get')->willReturn($this->createStub(SpConfig::class));
            $this->builder->method('build')->willThrowException($error);
        }
        $this->logger->expects(self::once())->method('error')
            ->with(self::stringContains('bad cert'));

        $rendered = $this->render($this->controller(true, true)->execute());

        self::assertSame(500, $rendered['code']);
        self::assertStringStartsWith('text/plain', $rendered['headers']['Content-Type']);
        self::assertStringNotContainsString('bad cert', (string)$rendered['body']);
    }
}
