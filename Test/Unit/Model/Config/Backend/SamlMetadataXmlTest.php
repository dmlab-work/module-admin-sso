<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Test\Unit\Model\Config\Backend;

use DmLab\AdminSso\Model\Config\Backend\SamlMetadataXml;
use DmLab\AdminSso\Test\Unit\Helper\SamlConfigStubTrait;
use DmLab\SsoCore\Exception\SamlMetadataException;
use DmLab\SsoCore\Model\Saml\IdpMetadataParser;

class SamlMetadataXmlTest extends BackendModelTestCase
{
    use SamlConfigStubTrait;

    private function model(?IdpMetadataParser $parser = null, ?string $storedEntityId = null): SamlMetadataXml
    {
        $config = $this->samlConfig($storedEntityId === null ? [] : ['idp_entity_id' => $storedEntityId]);

        return new SamlMetadataXml(...$this->args([$parser ?? new IdpMetadataParser(), $config]));
    }

    private function entity(string $entityId): string
    {
        $cert = preg_replace('/-----[A-Z ]+-----|\s+/', '', self::keyPair('idp')['cert']);

        return <<<XML
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="$entityId">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data><ds:X509Certificate>$cert</ds:X509Certificate></ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
                            Location="https://idp.example/sso"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>
XML;
    }

    private function twoEntities(): string
    {
        return '<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">'
            . $this->entity('https://idp.example/a') . $this->entity('https://idp.example/b')
            . '</md:EntitiesDescriptor>';
    }

    public function testValidMetadataStoredTrimmed(): void
    {
        $xml = $this->entity('https://idp.example/realm');
        self::assertSame($xml, $this->saved($this->model(), "\n  $xml  \n"));
    }

    public function testBlankStoredEmpty(): void
    {
        self::assertSame('', $this->saved($this->model(), " \n "));
    }

    public function testEntityIdFromTheFormSelectsTheIdp(): void
    {
        $xml = $this->twoEntities();
        self::assertSame($xml, $this->saved($this->model(), $xml, ['idp_entity_id' => ' https://idp.example/b ']));
    }

    public function testStoredEntityIdUsedWhenNotPosted(): void
    {
        // bin/magento config:set posts no sibling fields.
        $xml = $this->twoEntities();
        self::assertSame($xml, $this->saved($this->model(null, 'https://idp.example/b'), $xml));
    }

    public function testBlankEntityIdPassesNull(): void
    {
        $parser = $this->createMock(IdpMetadataParser::class);
        $parser->expects(self::once())->method('parse')->with('<xml/>', null);

        $this->saved($this->model($parser), '<xml/>', ['idp_entity_id' => '  ']);
    }

    public function testMultipleIdpsWithoutEntityIdRejected(): void
    {
        $this->assertRejected(
            $this->model(),
            $this->twoEntities(),
            'IdP metadata XML: SAML metadata holds 2 IdP entities; specify the entity ID'
            . ' (one of: https://idp.example/a, https://idp.example/b).'
        );
    }

    public function testUnknownEntityIdRejected(): void
    {
        $this->assertRejected(
            $this->model(),
            $this->entity('https://idp.example/a'),
            'IdP metadata XML: SAML metadata has no IdP entity "https://idp.example/x".',
            ['idp_entity_id' => 'https://idp.example/x']
        );
    }

    public function testInvalidXmlRejectedWithTheCauseChained(): void
    {
        $e = $this->assertRejected($this->model(), '<not-xml', 'IdP metadata XML: SAML IdP metadata is not valid XML.');
        self::assertInstanceOf(SamlMetadataException::class, $e->getPrevious());
    }
}
