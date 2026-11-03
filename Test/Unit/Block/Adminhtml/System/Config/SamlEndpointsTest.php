<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Test\Unit\Block\Adminhtml\System\Config;

use DmLab\AdminSso\Block\Adminhtml\System\Config\SamlEndpoints;
use DmLab\AdminSso\Model\Saml\SamlConfig;
use DmLab\AdminSso\Model\Saml\SamlEndpoints as Endpoints;
use DmLab\AdminSso\Test\Unit\Helper\SamlConfigStubTrait;
use Magento\Backend\Block\Template\Context;
use Magento\Framework\App\ObjectManager as AppObjectManager;
use Magento\Framework\Data\Form\Element\AbstractElement;
use Magento\Framework\Escaper;
use Magento\Framework\ObjectManagerInterface;
use Magento\Framework\View\Helper\SecureHtmlRenderer;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\TestCase;

#[AllowMockObjectsWithoutExpectations]
class SamlEndpointsTest extends TestCase
{
    use SamlConfigStubTrait;

    private const ACS = 'https://magento.loc/admin/adminsso/saml/acs/';
    private const METADATA = 'https://magento.loc/admin/adminsso/saml/metadata/';

    /** @var ObjectManagerInterface|null Restored after each test. */
    private ?ObjectManagerInterface $originalObjectManager = null;

    /** Backend Template pulls its helpers from the global ObjectManager. */
    protected function setUp(): void
    {
        $property = new \ReflectionProperty(AppObjectManager::class, '_instance');
        $this->originalObjectManager = $property->getValue();
        $property->setValue(null, $this->createStub(ObjectManagerInterface::class));
    }

    protected function tearDown(): void
    {
        (new \ReflectionProperty(AppObjectManager::class, '_instance'))->setValue(null, $this->originalObjectManager);
    }

    /**
     * @param array<string,mixed> $config
     */
    private function block(array $config, string $acsUrl = self::ACS): SamlEndpoints
    {
        $endpoints = $this->createStub(Endpoints::class);
        $endpoints->method('getAcsUrl')->willReturn($acsUrl);
        $endpoints->method('getMetadataUrl')->willReturn(self::METADATA);

        $escaper = $this->createStub(Escaper::class);
        $escaper->method('escapeHtml')->willReturnCallback(
            static fn ($value) => htmlspecialchars((string)$value, ENT_QUOTES)
        );
        $context = $this->createStub(Context::class);
        $context->method('getEscaper')->willReturn($escaper);

        return new SamlEndpoints(
            $context,
            $endpoints,
            $this->samlConfig($config),
            [],
            $this->createStub(SecureHtmlRenderer::class)
        );
    }

    private function elementHtml(SamlEndpoints $block): string
    {
        $method = new \ReflectionMethod($block, '_getElementHtml');

        return (string)$method->invoke($block, $this->createStub(AbstractElement::class));
    }

    public function testShowsAcsDefaultEntityIdAndMetadataUrl(): void
    {
        $html = $this->elementHtml($this->block([]));

        self::assertStringContainsString('<code>' . self::ACS . '</code>', $html);
        self::assertSame(2, substr_count($html, '<code>' . self::METADATA . '</code>'));
        self::assertStringNotContainsString('<input', $html);
        self::assertStringNotContainsString('<textarea', $html);
    }

    public function testShowsConfiguredEntityId(): void
    {
        $html = $this->elementHtml($this->block([SamlConfig::FIELD_SP_ENTITY_ID => 'urn:magento:admin']));

        self::assertStringContainsString('<code>urn:magento:admin</code>', $html);
        self::assertSame(1, substr_count($html, '<code>' . self::METADATA . '</code>'));
    }

    public function testValuesAreEscaped(): void
    {
        $html = $this->elementHtml($this->block(
            [SamlConfig::FIELD_SP_ENTITY_ID => '<script>x</script>'],
            'https://m.loc/acs/?a="b"'
        ));

        self::assertStringNotContainsString('<script>', $html);
        self::assertStringContainsString('&lt;script&gt;x&lt;/script&gt;', $html);
        self::assertStringContainsString('https://m.loc/acs/?a=&quot;b&quot;', $html);
    }

    public function testRenderDropsScopeAndInheritance(): void
    {
        $element = $this->getMockBuilder(AbstractElement::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['unsetData', 'getHtmlId'])
            ->getMock();
        $unset = [];
        $element->method('unsetData')->willReturnCallback(
            function ($key) use (&$unset, $element) {
                $unset[] = $key;
                return $element;
            }
        );

        $html = $this->block([])->render($element);

        self::assertSame(['scope', 'can_use_website_value', 'can_use_default_value'], $unset);
        self::assertStringContainsString(self::ACS, $html);
        self::assertStringNotContainsString('_inherit', $html);
    }
}
