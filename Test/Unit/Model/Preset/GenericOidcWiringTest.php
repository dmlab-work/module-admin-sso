<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Test\Unit\Model\Preset;

use DmLab\AdminSso\Model\ActiveProviderResolver;
use DmLab\AdminSso\Model\PresetRegistry;
use DmLab\SsoCore\Model\Oidc\UrlPolicy;
use DmLab\SsoCore\Model\Preset\GenericOidcConfig;
use DmLab\SsoCore\Model\Preset\GenericOidcConfigParser;
use DmLab\SsoCore\Model\Preset\GenericOidcPreset;
use Magento\Framework\App\Config\ScopeConfigInterface;
use PHPUnit\Framework\TestCase;

/**
 * Builds the generic preset the way etc/di.xml wires it.
 */
class GenericOidcWiringTest extends TestCase
{
    private function basePath(): string
    {
        $dom = new \DOMDocument();
        self::assertTrue($dom->load(dirname(__DIR__, 4) . '/etc/di.xml'));
        $nodes = (new \DOMXPath($dom))->query(
            '/config/virtualType[@name="DmLab\AdminSso\Model\Preset\GenericOidcConfig"]'
            . '/arguments/argument[@name="basePath"]'
        );
        self::assertSame(1, $nodes->length);

        return trim($nodes->item(0)->textContent);
    }

    /**
     * @param array<string,string|null> $values field => stored value
     * @param string[] $reads collects every config path read
     */
    private function preset(array $values, array &$reads = []): GenericOidcPreset
    {
        $basePath = $this->basePath();
        $scopeConfig = $this->createStub(ScopeConfigInterface::class);
        $scopeConfig->method('getValue')->willReturnCallback(
            function (string $path, string $scopeType, $scopeCode) use ($basePath, $values, &$reads) {
                self::assertSame(ScopeConfigInterface::SCOPE_TYPE_DEFAULT, $scopeType);
                self::assertNull($scopeCode);
                self::assertStringStartsWith($basePath . '/', $path);
                $reads[] = $path;

                return $values[substr($path, strlen($basePath) + 1)] ?? null;
            }
        );

        return new GenericOidcPreset(
            new GenericOidcConfig($scopeConfig, $basePath),
            new GenericOidcConfigParser(new UrlPolicy())
        );
    }

    public function testReaderReadsAdminSsoGenericPathsInDefaultScope(): void
    {
        $reads = [];
        $preset = $this->preset([GenericOidcConfig::FIELD_ISSUER_URL => 'https://kc.example/realms/magento/'], $reads);

        $preset->buildDiscoveryUrl(['client_id' => 'x']);
        $preset->getLabel();
        $preset->getDefaultScopes();
        $preset->getGroupsClaim();
        $preset->getAuthorizationParams(['client_id' => 'x']);

        self::assertSame('dmlab_admin_sso/generic', $this->basePath());
        foreach ([
            GenericOidcConfig::FIELD_ISSUER_URL,
            GenericOidcConfig::FIELD_DISPLAY_NAME,
            GenericOidcConfig::FIELD_SCOPES,
            GenericOidcConfig::FIELD_GROUPS_CLAIM,
            GenericOidcConfig::FIELD_EXTRA_AUTH_PARAMS,
        ] as $field) {
            self::assertContains('dmlab_admin_sso/generic/' . $field, $reads);
        }
    }

    public function testRegistryAndResolverReturnTheGenericPreset(): void
    {
        $preset = $this->preset([]);
        $registry = new PresetRegistry(['generic' => $preset]);

        self::assertSame($preset, $registry->get('generic'));

        $scopeConfig = $this->createMock(ScopeConfigInterface::class);
        $scopeConfig->method('getValue')
            ->with(ActiveProviderResolver::XML_PATH_ACTIVE_PROVIDER)
            ->willReturn('generic');

        self::assertSame($preset, (new ActiveProviderResolver($scopeConfig, $registry))->getActive());
    }

    public function testDiscoveryUrlIsBuiltFromTheStoredIssuer(): void
    {
        $preset = $this->preset([GenericOidcConfig::FIELD_ISSUER_URL => 'https://kc.example/realms/magento/']);

        self::assertSame(
            'https://kc.example/realms/magento/.well-known/openid-configuration',
            $preset->buildDiscoveryUrl(['client_id' => 'x'])
        );
    }

    public function testButtonLabelUsesDisplayNameOrDefault(): void
    {
        self::assertSame(
            'Sign in with Keycloak',
            $this->preset([GenericOidcConfig::FIELD_DISPLAY_NAME => 'Keycloak'])->getButtonLabel()
        );
        self::assertSame('SSO', $this->preset([])->getLabel());
        self::assertSame('Sign in with SSO', $this->preset([])->getButtonLabel());
    }

    public function testGroupsClaim(): void
    {
        $claim = GenericOidcConfig::FIELD_GROUPS_CLAIM;
        self::assertSame('groups', $this->preset([$claim => 'groups'])->getGroupsClaim());
        self::assertNull($this->preset([$claim => ''])->getGroupsClaim());
        // Unset → null here; the `groups` default comes from etc/config.xml.
        self::assertNull($this->preset([])->getGroupsClaim());
    }
}
