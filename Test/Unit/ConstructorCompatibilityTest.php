<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Test\Unit;

use DmLab\AdminSso\Controller\Adminhtml\Sso\Start;
use DmLab\AdminSso\Model\ActiveProviderResolver;
use DmLab\AdminSso\Model\Config\Source\ActiveProvider;
use DmLab\AdminSso\Model\Oidc\AuthorizationStarter;
use DmLab\AdminSso\Model\PresetRegistry;
use DmLab\SsoCore\Api\ProviderPresetInterface;
use Magento\Backend\App\Action\Context;
use Magento\Backend\Model\View\Result\Redirect;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\Controller\Result\RedirectFactory;
use Magento\Framework\Message\ManagerInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;

/**
 * Provider plugins construct these classes directly in their tests; pre-SAML argument lists must keep working.
 */
class ConstructorCompatibilityTest extends TestCase
{
    private function preset(string $code, string $label = 'Okta'): ProviderPresetInterface
    {
        $preset = $this->createStub(ProviderPresetInterface::class);
        $preset->method('getCode')->willReturn($code);
        $preset->method('getLabel')->willReturn($label);

        return $preset;
    }

    private function scopeConfig(string $activeCode): ScopeConfigInterface
    {
        $scopeConfig = $this->createStub(ScopeConfigInterface::class);
        $scopeConfig->method('getValue')->willReturn($activeCode);

        return $scopeConfig;
    }

    public function testResolverWithPreSamlArguments(): void
    {
        $okta = $this->preset('okta');
        $registry = new PresetRegistry([$okta]);

        $resolver = new ActiveProviderResolver($this->scopeConfig('okta'), $registry);
        self::assertSame($okta, $resolver->getActive());
        self::assertSame(ActiveProviderResolver::PROTOCOL_OIDC, $resolver->getActiveProtocol());
        self::assertNull($resolver->getActiveSaml());

        $saml = new ActiveProviderResolver($this->scopeConfig('saml'), $registry);
        self::assertNull($saml->getActive());
        self::assertNull($saml->getActiveProtocol());
        self::assertNull($saml->getActiveSaml());
    }

    public function testDropdownWithPreSamlArguments(): void
    {
        $registry = new PresetRegistry([$this->preset('okta')]);

        $values = static fn (ActiveProvider $source): array => array_column($source->toOptionArray(), 'value');
        self::assertSame(['', 'okta'], $values(new ActiveProvider($registry)));
        self::assertSame(['', 'okta'], $values(new ActiveProvider($registry, ['okta' => 'Okta (OIDC)'])));
    }

    public function testStartWithPreSamlArguments(): void
    {
        $redirect = $this->createMock(Redirect::class);
        $redirect->expects(self::once())->method('setUrl')->with('https://idp.example/authorize')->willReturnSelf();
        $redirect->expects(self::never())->method('setPath');
        $redirectFactory = $this->createStub(RedirectFactory::class);
        $redirectFactory->method('create')->willReturn($redirect);
        $context = $this->createStub(Context::class);
        $context->method('getResultRedirectFactory')->willReturn($redirectFactory);
        $context->method('getMessageManager')->willReturn($this->createStub(ManagerInterface::class));
        $starter = $this->createStub(AuthorizationStarter::class);
        $starter->method('start')->willReturn('https://idp.example/authorize');

        $controller = new Start($context, $starter, $this->createStub(LoggerInterface::class));
        self::assertSame($redirect, $controller->execute());
    }

    /**
     * @return array<string,array{0:class-string,1:array<string,string>}>
     */
    public static function preSamlSignatures(): array
    {
        return [
            'resolver' => [ActiveProviderResolver::class, [
                'scopeConfig' => ScopeConfigInterface::class,
                'presetRegistry' => PresetRegistry::class,
            ]],
            'dropdown' => [ActiveProvider::class, [
                'presetRegistry' => PresetRegistry::class,
                'optionLabels' => 'array',
            ]],
            'start' => [Start::class, [
                'context' => Context::class,
                'authorizationStarter' => AuthorizationStarter::class,
                'logger' => LoggerInterface::class,
            ]],
        ];
    }

    /**
     * @param class-string $class
     * @param array<string,string> $preSaml name => type, in order
     */
    #[DataProvider('preSamlSignatures')]
    public function testOnlyOptionalArgumentsAppended(string $class, array $preSaml): void
    {
        $params = (new \ReflectionClass($class))->getConstructor()->getParameters();
        $names = array_keys($preSaml);

        foreach ($params as $i => $param) {
            if ($i < count($preSaml)) {
                self::assertSame($names[$i], $param->getName(), $class);
                self::assertSame($preSaml[$names[$i]], (string)$param->getType(), $class);
                continue;
            }
            self::assertTrue($param->isOptional(), $class . '::$' . $param->getName() . ' must be optional');
            self::assertTrue($param->allowsNull(), $class . '::$' . $param->getName() . ' must be nullable');
        }
        self::assertGreaterThanOrEqual(count($preSaml), count($params), $class);
    }
}
