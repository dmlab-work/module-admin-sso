<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Test\Unit;

use Composer\InstalledVersions;
use DmLab\AdminSso\Model\Config\Source\NameIdFormat;
use DmLab\AdminSso\Model\Config\Source\SamlMetadataSource;
use DmLab\AdminSso\Model\Saml\GenericSamlPreset;
use DmLab\AdminSso\Model\Saml\SamlConfig;
use DmLab\SsoCore\Model\Preset\GenericOidcConfig;
use DmLab\SsoCore\Model\Preset\GenericOidcPreset;
use Magento\Framework\Config\Dom\UrnResolver;
use PHPUnit\Framework\TestCase;

class DiConfigTest extends TestCase
{
    private function xpath(string $file = 'etc/di.xml'): \DOMXPath
    {
        $dom = new \DOMDocument();
        self::assertTrue($dom->load(dirname(__DIR__, 2) . '/' . $file));

        $xpath = new \DOMXPath($dom);
        $xpath->registerNamespace('xsi', 'http://www.w3.org/2001/XMLSchema-instance');

        return $xpath;
    }

    public function testClientSecretIsMarkedSensitive(): void
    {
        $items = $this->xpath()->query(
            '/config/type[@name="Magento\Config\Model\Config\TypePool"]'
            . '/arguments/argument[@name="sensitive"]'
            . '/item[@name="dmlab_admin_sso/general/client_secret"]'
        );

        self::assertSame(1, $items->length);
        self::assertSame('1', trim($items->item(0)->textContent));
    }

    public function testSamlPrivateKeyIsMarkedSensitive(): void
    {
        $items = $this->xpath()->query(
            '/config/type[@name="Magento\Config\Model\Config\TypePool"]'
            . '/arguments/argument[@name="sensitive"]'
            . '/item[@name="' . SamlConfig::BASE_PATH . '/' . SamlConfig::FIELD_SP_PRIVATE_KEY . '"]'
        );

        self::assertSame(1, $items->length);
        self::assertSame('1', trim($items->item(0)->textContent));
    }

    public function testSamlDefaults(): void
    {
        $xpath = $this->xpath('etc/config.xml');
        $expected = [
            SamlConfig::FIELD_IDP_METADATA_SOURCE => SamlMetadataSource::URL,
            SamlConfig::FIELD_NAME_ID_FORMAT => NameIdFormat::UNSPECIFIED,
            SamlConfig::FIELD_SIGN_AUTHN_REQUESTS => '0',
            SamlConfig::FIELD_REQUIRE_ENCRYPTED_ASSERTIONS => '0',
            SamlConfig::FIELD_ALLOW_IDP_INITIATED => '0',
            SamlConfig::FIELD_TRUST_EMAIL => '0',
        ];

        $actual = [];
        foreach ($xpath->query('/config/default/' . SamlConfig::BASE_PATH . '/*') as $node) {
            $actual[$node->nodeName] = trim($node->textContent);
        }
        self::assertSame($expected, $actual);
    }

    public function testEnforceSsoPluginsUserAuthenticateInGlobalScope(): void
    {
        // Global scope so webapi_rest (admin token endpoint) is covered, not just adminhtml.
        $query = '/config/type[@name="Magento\User\Model\User"]'
            . '/plugin[@name="dmlab_admin_sso_enforce"][@type="DmLab\AdminSso\Plugin\Backend\EnforceSso"]';

        self::assertSame(1, $this->xpath()->query($query)->length);
        self::assertSame(0, $this->xpath('etc/adminhtml/di.xml')->query($query)->length);
        self::assertTrue(method_exists(\Magento\User\Model\User::class, 'authenticate'));
    }

    public function testBreakGlassIsOffByDefault(): void
    {
        $nodes = $this->xpath('etc/config.xml')->query('/config/default/dmlab_admin_sso/general/break_glass');

        self::assertSame(1, $nodes->length);
        self::assertSame('0', trim($nodes->item(0)->textContent));
    }

    public function testTrustIdpMfaIsOnByDefault(): void
    {
        // On, but 2FA is only skipped with amr/acr MFA evidence (IdpMfaPolicy).
        $nodes = $this->xpath('etc/config.xml')->query('/config/default/dmlab_admin_sso/general/trust_idp_mfa');

        self::assertSame(1, $nodes->length);
        self::assertSame('1', trim($nodes->item(0)->textContent));
    }

    public function testIdpLogoutIsOffByDefaultAndPluginsAdminLogout(): void
    {
        $nodes = $this->xpath('etc/config.xml')->query('/config/default/dmlab_admin_sso/general/idp_logout');
        self::assertSame(1, $nodes->length);
        self::assertSame('0', trim($nodes->item(0)->textContent));

        $query = '/config/type[@name="Magento\Backend\Controller\Adminhtml\Auth\Logout"]'
            . '/plugin[@name="dmlab_admin_sso_idp_logout"][@type="DmLab\AdminSso\Plugin\Backend\IdpLogout"]';
        self::assertSame(1, $this->xpath('etc/adminhtml/di.xml')->query($query)->length);
        self::assertTrue(method_exists(\Magento\Backend\Controller\Adminhtml\Auth\Logout::class, 'execute'));
    }

    public function testGenericOidcDefaults(): void
    {
        $xpath = $this->xpath('etc/config.xml');
        $base = '/config/default/dmlab_admin_sso/generic/';

        $scopes = $xpath->query($base . 'scopes');
        self::assertSame(1, $scopes->length);
        self::assertSame('openid profile email', trim($scopes->item(0)->textContent));

        $claim = $xpath->query($base . 'groups_claim');
        self::assertSame(1, $claim->length);
        self::assertSame('groups', trim($claim->item(0)->textContent));

        foreach (['issuer_url', 'display_name', 'extra_auth_params'] as $field) {
            self::assertSame(0, $xpath->query($base . $field)->length, $field);
        }
    }

    public function testGenericOidcConfigReaderReadsDefaultScopeUnderAdminSsoPath(): void
    {
        $base = '/config/virtualType[@name="DmLab\AdminSso\Model\Preset\GenericOidcConfig"]';
        $xpath = $this->xpath();

        self::assertSame(1, $xpath->query($base . '[@type="' . GenericOidcConfig::class . '"]')->length);
        $basePath = $xpath->query($base . '/arguments/argument[@name="basePath"][@xsi:type="string"]');
        self::assertSame(1, $basePath->length);
        self::assertSame('dmlab_admin_sso/generic', trim($basePath->item(0)->textContent));
        self::assertSame(0, $xpath->query($base . '/arguments/argument[@name="scopeType"]')->length);
    }

    public function testGenericOidcPresetIsRegisteredWithItsReader(): void
    {
        $base = '/config/virtualType[@name="DmLab\AdminSso\Model\Preset\GenericOidcPreset"]';
        $xpath = $this->xpath();

        self::assertSame(1, $xpath->query($base . '[@type="' . GenericOidcPreset::class . '"]')->length);
        $config = $xpath->query($base . '/arguments/argument[@name="config"][@xsi:type="object"]');
        self::assertSame(1, $config->length);
        self::assertSame('DmLab\AdminSso\Model\Preset\GenericOidcConfig', trim($config->item(0)->textContent));

        $item = $xpath->query(
            '/config/type[@name="DmLab\AdminSso\Model\PresetRegistry"]'
            . '/arguments/argument[@name="presets"]/item[@name="generic"][@xsi:type="object"]'
        );
        self::assertSame(1, $item->length);
        self::assertSame('DmLab\AdminSso\Model\Preset\GenericOidcPreset', trim($item->item(0)->textContent));
    }

    public function testGenericOidcHasItsOwnDropdownLabel(): void
    {
        $item = $this->xpath()->query(
            '/config/type[@name="DmLab\AdminSso\Model\Config\Source\ActiveProvider"]'
            . '/arguments/argument[@name="optionLabels"][@xsi:type="array"]'
            . '/item[@name="generic"][@xsi:type="string"][@translate="true"]'
        );

        self::assertSame(1, $item->length);
        self::assertSame('Generic OIDC', trim($item->item(0)->textContent));
    }

    public function testGenericSamlPresetIsRegistered(): void
    {
        $items = $this->xpath()->query(
            '/config/type[@name="DmLab\AdminSso\Model\Saml\SamlPresetRegistry"]'
            . '/arguments/argument[@name="presets"][@xsi:type="array"]/item[@xsi:type="object"]'
        );

        self::assertSame(1, $items->length);
        self::assertSame(GenericSamlPreset::CODE, $items->item(0)->getAttribute('name'));
        self::assertSame(GenericSamlPreset::class, trim($items->item(0)->textContent));
    }

    public function testNoShippedSamlCodeClashesWithOidcPresets(): void
    {
        $xpath = $this->xpath();
        $codes = static function (string $registry) use ($xpath): array {
            $names = [];
            foreach ($xpath->query(
                '/config/type[@name="' . $registry . '"]/arguments/argument[@name="presets"]/item'
            ) as $item) {
                $names[] = $item->getAttribute('name');
            }

            return $names;
        };

        $oidc = $codes('DmLab\AdminSso\Model\PresetRegistry');
        $saml = $codes('DmLab\AdminSso\Model\Saml\SamlPresetRegistry');
        self::assertNotEmpty($oidc);
        self::assertNotEmpty($saml);
        self::assertSame([], array_intersect($oidc, $saml));
    }

    public function testSamlPresetRegistryIsWiredIntoResolverAndDropdown(): void
    {
        $xpath = $this->xpath();
        foreach ([
            'DmLab\AdminSso\Model\ActiveProviderResolver',
            'DmLab\AdminSso\Model\Config\Source\ActiveProvider',
        ] as $type) {
            $args = $xpath->query(
                '/config/type[@name="' . $type . '"]'
                . '/arguments/argument[@name="samlPresetRegistry"][@xsi:type="object"]'
            );
            self::assertSame(1, $args->length, $type);
            self::assertSame('DmLab\AdminSso\Model\Saml\SamlPresetRegistry', trim($args->item(0)->textContent));
        }
    }

    public function testStartControllerIsWiredForSaml(): void
    {
        $base = '/config/type[@name="DmLab\AdminSso\Controller\Adminhtml\Sso\Start"]/arguments/argument';
        $xpath = $this->xpath('etc/adminhtml/di.xml');
        foreach ([
            'activeProviderResolver' => 'DmLab\AdminSso\Model\ActiveProviderResolver',
            'samlLoginStarter' => 'DmLab\AdminSso\Model\Saml\LoginStarter',
        ] as $name => $type) {
            $args = $xpath->query($base . '[@name="' . $name . '"][@xsi:type="object"]');
            self::assertSame(1, $args->length, $name);
            self::assertSame($type, trim($args->item(0)->textContent));
            self::assertTrue(class_exists($type));
        }
    }

    public function testSamlRequestStateStorageIsTheCookieStorage(): void
    {
        $nodes = $this->xpath()->query(
            '/config/preference[@for="DmLab\SsoCore\Api\SamlRequestStateStorageInterface"]'
        );
        self::assertSame(1, $nodes->length);
        $type = $nodes->item(0)->getAttribute('type');
        self::assertSame('DmLab\AdminSso\Model\Saml\Session\RequestStateCookieStorage', $type);
        self::assertTrue(class_exists($type));
    }

    public function testNoGenericOidcConfigPreference(): void
    {
        foreach (['etc/di.xml', 'etc/adminhtml/di.xml'] as $file) {
            $nodes = $this->xpath($file)->query(
                '/config/preference[@for="DmLab\SsoCore\Api\GenericOidcConfigInterface"]'
            );
            self::assertSame(0, $nodes->length, $file);
        }
    }

    public function testDiFilesValidateAgainstFrameworkSchema(): void
    {
        $xsd = InstalledVersions::getInstallPath('magento/framework') . '/ObjectManager/etc/config.xsd';
        self::assertFileExists($xsd);

        // The schema pulls in urn:magento:framework:* includes.
        libxml_set_external_entity_loader([new UrnResolver(), 'registerEntityLoader']);
        try {
            foreach (['etc/di.xml', 'etc/adminhtml/di.xml'] as $file) {
                $dom = new \DOMDocument();
                self::assertTrue($dom->load(dirname(__DIR__, 2) . '/' . $file));
                $previous = libxml_use_internal_errors(true);
                $valid = $dom->schemaValidate($xsd);
                $errors = array_map(static fn(\LibXMLError $e): string => trim($e->message), libxml_get_errors());
                libxml_clear_errors();
                libxml_use_internal_errors($previous);
                self::assertTrue($valid, $file . ': ' . implode('; ', $errors));
            }
        } finally {
            libxml_set_external_entity_loader(null);
        }
    }
}
