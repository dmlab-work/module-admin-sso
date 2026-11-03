<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Test\Unit\Block\Adminhtml\System\Config;

use DmLab\AdminSso\Block\Adminhtml\System\Config\SamlPrivateKey;
use DmLab\AdminSso\Model\Config\Backend\SamlPrivateKey as Backend;
use DmLab\AdminSso\Model\Saml\Pem;
use DmLab\AdminSso\Test\Unit\Helper\SamlConfigStubTrait;
use DmLab\AdminSso\Test\Unit\Model\Config\Backend\BackendModelTestCase;
use Magento\Backend\Block\Template\Context;
use Magento\Framework\App\Config\Data\ProcessorInterface;
use Magento\Framework\App\ObjectManager as AppObjectManager;
use Magento\Framework\Data\Form\Element\AbstractElement;
use Magento\Framework\Encryption\EncryptorInterface;
use Magento\Framework\ObjectManagerInterface;
use Magento\Framework\View\Helper\SecureHtmlRenderer;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;

#[AllowMockObjectsWithoutExpectations]
class SamlPrivateKeyTest extends BackendModelTestCase
{
    use SamlConfigStubTrait;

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

    /** Element whose HTML is its current value, as a textarea would render it. */
    private function render(?string $value): string
    {
        $element = $this->getMockBuilder(AbstractElement::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['getElementHtml'])
            ->getMock();
        $element->method('getElementHtml')->willReturnCallback(static fn () => (string)$element->getValue());
        $element->setValue($value);

        $block = new SamlPrivateKey(
            $this->createStub(Context::class),
            [],
            $this->createStub(SecureHtmlRenderer::class)
        );
        $method = new \ReflectionMethod($block, '_getElementHtml');

        return (string)$method->invoke($block, $element);
    }

    public function testStoredCiphertextRendersAsTheMask(): void
    {
        $html = $this->render('0:3:ciphertext');

        self::assertSame(Backend::MASK, $html);
    }

    public function testNoStoredKeyRendersEmpty(): void
    {
        self::assertSame('', $this->render(null));
    }

    public function testFormLoadSaveCycleKeepsTheStoredKey(): void
    {
        $encryptor = $this->createStub(EncryptorInterface::class);
        $encryptor->method('encrypt')->willReturnCallback(static fn (string $v): string => 'enc:' . $v);
        $backend = new Backend(...$this->args([$encryptor, new Pem(), $this->samlConfig([])]));
        // The config form hands the raw stored value to processor backends without calling afterLoad().
        self::assertInstanceOf(ProcessorInterface::class, $backend);

        $posted = $this->render('enc:' . self::keyPair()['key']);
        $this->saved($backend, $posted);

        self::assertFalse($backend->isSaveAllowed());
    }
}
