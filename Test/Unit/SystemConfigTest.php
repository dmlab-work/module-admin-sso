<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Test\Unit;

use Composer\InstalledVersions;
use DmLab\AdminSso\Block\Adminhtml\System\Config\SamlEndpoints;
use DmLab\AdminSso\Block\Adminhtml\System\Config\SamlPrivateKey as SamlPrivateKeyField;
use DmLab\AdminSso\Model\Config\Backend\SamlCertificate;
use DmLab\AdminSso\Model\Config\Backend\SamlMetadataUrl;
use DmLab\AdminSso\Model\Config\Backend\SamlMetadataXml;
use DmLab\AdminSso\Model\Config\Backend\SamlPrivateKey;
use DmLab\AdminSso\Model\Config\Source\NameIdFormat;
use DmLab\AdminSso\Model\Config\Source\SamlMetadataSource;
use DmLab\AdminSso\Model\Saml\SamlConfig;
use DmLab\SsoCore\Model\Config\Backend\ExtraAuthParams;
use DmLab\SsoCore\Model\Config\Backend\IssuerUrl;
use DmLab\SsoCore\Model\Config\Backend\Scopes;
use DmLab\SsoCore\Model\Preset\GenericOidcConfig;
use Magento\Config\Model\Config\Source\Yesno;
use PHPUnit\Framework\TestCase;

class SystemConfigTest extends TestCase
{
    private const GROUP = '/config/system/section[@id="dmlab_admin_sso"]/group[@id="generic"]';
    private const SAML_GROUP = '/config/system/section[@id="dmlab_admin_sso"]/group[@id="saml"]';

    private function root(): string
    {
        return dirname(__DIR__, 2);
    }

    private function dom(string $file): \DOMDocument
    {
        $dom = new \DOMDocument();
        self::assertTrue($dom->load($this->root() . '/' . $file));

        return $dom;
    }

    private function xpath(string $file = 'etc/adminhtml/system.xml'): \DOMXPath
    {
        $xpath = new \DOMXPath($this->dom($file));
        $xpath->registerNamespace('xsi', 'http://www.w3.org/2001/XMLSchema-instance');

        return $xpath;
    }

    private function group(string $query = self::GROUP): \DOMElement
    {
        $nodes = $this->xpath()->query($query);
        self::assertSame(1, $nodes->length);

        return $nodes->item(0);
    }

    /**
     * @return array<string, \DOMElement>
     */
    private function fields(string $group = self::GROUP): array
    {
        $fields = [];
        foreach ($this->xpath()->query($group . '/field') as $field) {
            $fields[$field->getAttribute('id')] = $field;
        }

        return $fields;
    }

    private function child(\DOMElement $node, string $name): ?string
    {
        foreach ($node->childNodes as $child) {
            if ($child instanceof \DOMElement && $child->tagName === $name) {
                return trim($child->textContent);
            }
        }

        return null;
    }

    public function testSystemXmlValidatesAgainstConfigSchema(): void
    {
        $xsd = InstalledVersions::getInstallPath('magento/module-config') . '/etc/system_file.xsd';
        self::assertFileExists($xsd);

        $dom = $this->dom('etc/adminhtml/system.xml');
        $previous = libxml_use_internal_errors(true);
        $valid = $dom->schemaValidate($xsd);
        $errors = array_map(static fn(\LibXMLError $e): string => trim($e->message), libxml_get_errors());
        libxml_clear_errors();
        libxml_use_internal_errors($previous);

        self::assertTrue($valid, implode('; ', $errors));
    }

    public function testGenericGroupDependsOnEnabledSsoAndGenericProvider(): void
    {
        $depends = [];
        foreach ($this->xpath()->query(self::GROUP . '/depends/field') as $field) {
            $depends[$field->getAttribute('id')] = trim($field->textContent);
        }

        self::assertSame(
            [
                'dmlab_admin_sso/general/enabled' => '1',
                'dmlab_admin_sso/general/active_provider' => 'generic',
            ],
            $depends
        );
        self::assertSame('Generic OIDC', $this->child($this->group(), 'label'));
    }

    public function testGenericGroupAndFieldsAreDefaultScopeOnly(): void
    {
        $nodes = array_merge([$this->group()], array_values($this->fields()));
        foreach ($nodes as $node) {
            $id = $node->getAttribute('id');
            self::assertSame('1', $node->getAttribute('showInDefault'), $id);
            self::assertSame('0', $node->getAttribute('showInWebsite'), $id);
            self::assertSame('0', $node->getAttribute('showInStore'), $id);
        }
    }

    public function testFieldPathsMatchTheGenericOidcReader(): void
    {
        self::assertSame(
            [
                GenericOidcConfig::FIELD_ISSUER_URL,
                GenericOidcConfig::FIELD_DISPLAY_NAME,
                GenericOidcConfig::FIELD_SCOPES,
                GenericOidcConfig::FIELD_GROUPS_CLAIM,
                GenericOidcConfig::FIELD_EXTRA_AUTH_PARAMS,
            ],
            array_keys($this->fields())
        );

        $basePath = $this->xpath('etc/di.xml')->query(
            '/config/virtualType[@name="DmLab\AdminSso\Model\Preset\GenericOidcConfig"]'
            . '/arguments/argument[@name="basePath"]'
        );
        self::assertSame(1, $basePath->length);
        $group = $this->group();
        $section = $group->parentNode;
        self::assertInstanceOf(\DOMElement::class, $section);
        self::assertSame(
            $section->getAttribute('id') . '/' . $group->getAttribute('id'),
            trim($basePath->item(0)->textContent)
        );
    }

    public function testFieldTypesAndBackendModels(): void
    {
        $expected = [
            GenericOidcConfig::FIELD_ISSUER_URL => ['text', IssuerUrl::class],
            GenericOidcConfig::FIELD_DISPLAY_NAME => ['text', null],
            GenericOidcConfig::FIELD_SCOPES => ['text', Scopes::class],
            GenericOidcConfig::FIELD_GROUPS_CLAIM => ['text', null],
            GenericOidcConfig::FIELD_EXTRA_AUTH_PARAMS => ['textarea', ExtraAuthParams::class],
        ];

        foreach ($this->fields() as $id => $field) {
            [$type, $backend] = $expected[$id];
            self::assertSame($type, $field->getAttribute('type'), $id);
            self::assertSame($backend, $this->child($field, 'backend_model'), $id);
            if ($backend !== null) {
                self::assertTrue(class_exists($backend), $backend);
            }
        }
    }

    public function testSamlGroupDependsOnEnabledSsoAndSamlProvider(): void
    {
        $depends = [];
        foreach ($this->xpath()->query(self::SAML_GROUP . '/depends/field') as $field) {
            $depends[$field->getAttribute('id')] = trim($field->textContent);
        }

        self::assertSame(
            [
                'dmlab_admin_sso/general/enabled' => '1',
                'dmlab_admin_sso/general/active_provider' => 'saml',
            ],
            $depends
        );
        $group = $this->group(self::SAML_GROUP);
        self::assertSame('SAML 2.0', $this->child($group, 'label'));
        self::assertGreaterThan(
            (int)$this->group()->getAttribute('sortOrder'),
            (int)$group->getAttribute('sortOrder')
        );
    }

    public function testSamlGroupAndFieldsAreDefaultScopeOnly(): void
    {
        $nodes = array_merge([$this->group(self::SAML_GROUP)], array_values($this->fields(self::SAML_GROUP)));
        foreach ($nodes as $node) {
            $id = $node->getAttribute('id');
            self::assertSame('1', $node->getAttribute('showInDefault'), $id);
            self::assertSame('0', $node->getAttribute('showInWebsite'), $id);
            self::assertSame('0', $node->getAttribute('showInStore'), $id);
        }
        $group = $this->group(self::SAML_GROUP);
        $section = $group->parentNode;
        self::assertInstanceOf(\DOMElement::class, $section);
        self::assertSame(
            SamlConfig::BASE_PATH,
            $section->getAttribute('id') . '/' . $group->getAttribute('id')
        );
    }

    public function testSamlFieldTypesAndModels(): void
    {
        $yesNo = Yesno::class;
        // field => [type, source model, backend model]
        $expected = [
            'endpoints' => ['label', null, null],
            SamlConfig::FIELD_DISPLAY_NAME => ['text', null, null],
            SamlConfig::FIELD_IDP_METADATA_SOURCE => ['select', SamlMetadataSource::class, null],
            SamlConfig::FIELD_IDP_METADATA_URL => ['text', null, SamlMetadataUrl::class],
            SamlConfig::FIELD_IDP_METADATA_XML => ['textarea', null, SamlMetadataXml::class],
            SamlConfig::FIELD_IDP_ENTITY_ID => ['text', null, null],
            SamlConfig::FIELD_SP_ENTITY_ID => ['text', null, null],
            SamlConfig::FIELD_NAME_ID_FORMAT => ['select', NameIdFormat::class, null],
            SamlConfig::FIELD_SP_CERTIFICATE => ['textarea', null, SamlCertificate::class],
            SamlConfig::FIELD_SP_PRIVATE_KEY => ['textarea', null, SamlPrivateKey::class],
            SamlConfig::FIELD_SIGN_AUTHN_REQUESTS => ['select', $yesNo, null],
            SamlConfig::FIELD_REQUIRE_ENCRYPTED_ASSERTIONS => ['select', $yesNo, null],
            SamlConfig::FIELD_EMAIL_ATTRIBUTE => ['text', null, null],
            SamlConfig::FIELD_NAME_ATTRIBUTE => ['text', null, null],
            SamlConfig::FIELD_GROUPS_ATTRIBUTE => ['text', null, null],
            SamlConfig::FIELD_SUBJECT_ATTRIBUTE => ['text', null, null],
            SamlConfig::FIELD_TRUST_EMAIL => ['select', $yesNo, null],
            SamlConfig::FIELD_ALLOW_IDP_INITIATED => ['select', $yesNo, null],
        ];

        $fields = $this->fields(self::SAML_GROUP);
        self::assertSame(array_keys($expected), array_keys($fields));
        foreach ($fields as $id => $field) {
            [$type, $source, $backend] = $expected[$id];
            self::assertSame($type, $field->getAttribute('type'), $id);
            self::assertSame($source, $this->child($field, 'source_model'), $id);
            self::assertSame($backend, $this->child($field, 'backend_model'), $id);
            foreach ([$source, $backend] as $class) {
                if ($class !== null) {
                    self::assertTrue(class_exists($class), $class);
                }
            }
        }
    }

    public function testSamlPrivateKeyIsRenderedMasked(): void
    {
        $fields = $this->fields(self::SAML_GROUP);
        self::assertSame(
            SamlPrivateKeyField::class,
            $this->child($fields[SamlConfig::FIELD_SP_PRIVATE_KEY], 'frontend_model')
        );
        self::assertTrue(class_exists(SamlPrivateKeyField::class));
    }

    public function testSamlEndpointsFieldIsFirstAndRenderedByTheBlock(): void
    {
        $fields = $this->fields(self::SAML_GROUP);
        self::assertSame('endpoints', array_key_first($fields));
        self::assertSame(SamlEndpoints::class, $this->child($fields['endpoints'], 'frontend_model'));
        self::assertTrue(class_exists(SamlEndpoints::class));
        foreach (array_slice($fields, 1) as $id => $field) {
            self::assertGreaterThan(
                (int)$fields['endpoints']->getAttribute('sortOrder'),
                (int)$field->getAttribute('sortOrder'),
                $id
            );
        }
    }

    public function testSamlMetadataFieldsDependOnTheSource(): void
    {
        $fields = $this->fields(self::SAML_GROUP);
        foreach ([
            SamlConfig::FIELD_IDP_METADATA_URL => SamlMetadataSource::URL,
            SamlConfig::FIELD_IDP_METADATA_XML => SamlMetadataSource::XML,
        ] as $id => $source) {
            $depends = (new \DOMXPath($fields[$id]->ownerDocument))->query('depends/field', $fields[$id]);
            self::assertSame(1, $depends->length, $id);
            self::assertSame(SamlConfig::FIELD_IDP_METADATA_SOURCE, $depends->item(0)->getAttribute('id'));
            self::assertSame($source, trim($depends->item(0)->textContent));
        }
    }

    public function testSamlRiskCommentsAreShown(): void
    {
        $fields = $this->fields(self::SAML_GROUP);

        self::assertStringContainsString(
            'login CSRF',
            (string)$this->child($fields[SamlConfig::FIELD_ALLOW_IDP_INITIATED], 'comment')
        );
        self::assertStringContainsString(
            'verified',
            (string)$this->child($fields[SamlConfig::FIELD_TRUST_EMAIL], 'comment')
        );
        $general = $this->fields('/config/system/section/group[@id="general"]');
        self::assertStringContainsString('SAML', (string)$this->child($general['active_provider'], 'comment'));
    }
}
