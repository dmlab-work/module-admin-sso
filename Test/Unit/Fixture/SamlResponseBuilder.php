<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Test\Unit\Fixture;

use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

/**
 * Fluent builder for a signed (optionally encrypted) `samlp:Response` with one assertion, plus IdP metadata.
 */
class SamlResponseBuilder
{
    public const NAMEID_PERSISTENT = 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent';

    private const NS_SAMLP = 'urn:oasis:names:tc:SAML:2.0:protocol';
    private const NS_SAML = 'urn:oasis:names:tc:SAML:2.0:assertion';

    /** @var string|null */
    private ?string $inResponseTo = null;
    /** @var string */
    private string $nameId = 'idp-subject-1';
    /** @var array<string,string[]> */
    private array $attributes = [];
    /** @var string */
    private string $signingKey = SamlKeys::IDP;
    /** @var string|null */
    private ?string $encryptToCert = null;
    /** @var callable|null */
    private $tamper = null;

    /**
     * @param string $issuer IdP entity ID
     * @param string $audience SP entity ID
     * @param string $acsUrl Destination and Recipient
     */
    public function __construct(
        private readonly string $issuer,
        private readonly string $audience,
        private readonly string $acsUrl
    ) {
    }

    /**
     * IdP metadata XML with an HTTP-Redirect SSO endpoint and the named signing certificate.
     *
     * @param string $entityId
     * @param string $ssoUrl
     * @param string $certName
     * @return string
     */
    public static function idpMetadata(string $entityId, string $ssoUrl, string $certName = SamlKeys::IDP): string
    {
        return '<?xml version="1.0" encoding="UTF-8"?>'
            . '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"'
            . ' xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="' . self::e($entityId) . '">'
            . '<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
            . '<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>'
            . SamlKeys::certificateBase64($certName)
            . '</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>'
            . '<md:NameIDFormat>' . self::NAMEID_PERSISTENT . '</md:NameIDFormat>'
            . '<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"'
            . ' Location="' . self::e($ssoUrl) . '"/>'
            . '</md:IDPSSODescriptor>'
            . '</md:EntityDescriptor>';
    }

    /**
     * Set `InResponseTo` on the response and subject confirmation (null = unsolicited).
     *
     * @param string|null $requestId
     * @return self
     */
    public function inResponseTo(?string $requestId): self
    {
        $this->inResponseTo = $requestId;
        return $this;
    }

    /**
     * Set the persistent NameID.
     *
     * @param string $nameId
     * @return self
     */
    public function nameId(string $nameId): self
    {
        $this->nameId = $nameId;
        return $this;
    }

    /**
     * Add an attribute (multi-value).
     *
     * @param string $name
     * @param string ...$values
     * @return self
     */
    public function attribute(string $name, string ...$values): self
    {
        $this->attributes[$name] = $values;
        return $this;
    }

    /**
     * Sign the assertion with the named {@see SamlKeys} pair (IdP by default).
     *
     * @param string $keyName
     * @return self
     */
    public function signWith(string $keyName): self
    {
        $this->signingKey = $keyName;
        return $this;
    }

    /**
     * Encrypt the signed assertion to the named certificate.
     *
     * @param string $certName
     * @return self
     */
    public function encryptTo(string $certName): self
    {
        $this->encryptToCert = $certName;
        return $this;
    }

    /**
     * Modify the final document after signing/encryption: `fn(\DOMDocument $doc): void`.
     *
     * @param callable $tamper
     * @return self
     */
    public function tamper(callable $tamper): self
    {
        $this->tamper = $tamper;
        return $this;
    }

    /**
     * Build the base64 `SAMLResponse` POST value.
     *
     * @return string
     */
    public function build(): string
    {
        $doc = new \DOMDocument();
        $doc->loadXML($this->responseXml());
        /** @var \DOMElement $assertion */
        $assertion = $doc->getElementsByTagNameNS(self::NS_SAML, 'Assertion')->item(0);

        $this->sign($assertion);
        if ($this->encryptToCert !== null) {
            $this->encrypt($assertion);
        }
        if ($this->tamper !== null) {
            ($this->tamper)($doc);
        }

        return base64_encode((string)$doc->saveXML());
    }

    /**
     * Enveloped exclusive-C14N RSA-SHA256 signature right after the assertion's `saml:Issuer`.
     *
     * @param \DOMElement $element
     * @return void
     */
    private function sign(\DOMElement $element): void
    {
        $dsig = new XMLSecurityDSig();
        $dsig->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
        $dsig->addReference(
            $element,
            XMLSecurityDSig::SHA256,
            ['http://www.w3.org/2000/09/xmldsig#enveloped-signature', XMLSecurityDSig::EXC_C14N],
            ['id_name' => 'ID', 'overwrite' => false]
        );
        $key = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, ['type' => 'private']);
        $key->loadKey(SamlKeys::privateKey($this->signingKey));
        $dsig->sign($key);
        $dsig->add509Cert(SamlKeys::certificate($this->signingKey));

        $issuer = $element->getElementsByTagNameNS(self::NS_SAML, 'Issuer')->item(0);
        $dsig->insertSignature($element, $issuer->nextSibling);
    }

    /**
     * Replace the assertion with `saml:EncryptedAssertion` (AES-256-CBC, RSA-OAEP key transport).
     *
     * @param \DOMElement $assertion
     * @return void
     */
    private function encrypt(\DOMElement $assertion): void
    {
        $symmetricKey = new XMLSecurityKey(XMLSecurityKey::AES256_CBC);
        $symmetricKey->generateSessionKey();
        $transportKey = new XMLSecurityKey(XMLSecurityKey::RSA_OAEP_MGF1P, ['type' => 'public']);
        $transportKey->loadKey(SamlKeys::certificate((string)$this->encryptToCert), false, true);

        $enc = new XMLSecEnc();
        $enc->setNode($assertion);
        $enc->type = XMLSecEnc::Element;
        $enc->encryptKey($transportKey, $symmetricKey);
        $encryptedData = $enc->encryptNode($symmetricKey, false);

        $doc = $assertion->ownerDocument;
        $wrapper = $doc->createElementNS(self::NS_SAML, 'saml:EncryptedAssertion');
        $wrapper->appendChild($doc->importNode($encryptedData, true));
        $assertion->parentNode->replaceChild($wrapper, $assertion);
    }

    /**
     * Unsigned response XML valid for five minutes; namespaces declared on the assertion so it serializes alone.
     *
     * @return string
     */
    private function responseXml(): string
    {
        $now = time();
        $issueInstant = self::instant($now);
        $notOnOrAfter = self::instant($now + 300);
        $inResponseTo = $this->inResponseTo === null ? '' : ' InResponseTo="' . self::e($this->inResponseTo) . '"';
        $issuer = '<saml:Issuer>' . self::e($this->issuer) . '</saml:Issuer>';

        $attributes = '';
        foreach ($this->attributes as $name => $values) {
            $attributes .= '<saml:Attribute Name="' . self::e($name) . '">';
            foreach ($values as $value) {
                $attributes .= '<saml:AttributeValue xsi:type="xs:string">' . self::e($value)
                    . '</saml:AttributeValue>';
            }
            $attributes .= '</saml:Attribute>';
        }
        $attributeStatement = $attributes === ''
            ? ''
            : '<saml:AttributeStatement>' . $attributes . '</saml:AttributeStatement>';

        return '<samlp:Response xmlns:samlp="' . self::NS_SAMLP . '" xmlns:saml="' . self::NS_SAML . '"'
            . ' ID="' . self::randomId() . '" Version="2.0" IssueInstant="' . $issueInstant . '"'
            . ' Destination="' . self::e($this->acsUrl) . '"' . $inResponseTo . '>'
            . $issuer
            . '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>'
            . '<saml:Assertion xmlns:saml="' . self::NS_SAML . '"'
            . ' xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"'
            . ' ID="' . self::randomId() . '" Version="2.0" IssueInstant="' . $issueInstant . '">'
            . $issuer
            . '<saml:Subject>'
            . '<saml:NameID Format="' . self::NAMEID_PERSISTENT . '">' . self::e($this->nameId) . '</saml:NameID>'
            . '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
            . '<saml:SubjectConfirmationData NotOnOrAfter="' . $notOnOrAfter . '"'
            . ' Recipient="' . self::e($this->acsUrl) . '"' . $inResponseTo . '/>'
            . '</saml:SubjectConfirmation>'
            . '</saml:Subject>'
            . '<saml:Conditions NotBefore="' . self::instant($now - 60) . '" NotOnOrAfter="' . $notOnOrAfter . '">'
            . '<saml:AudienceRestriction><saml:Audience>' . self::e($this->audience) . '</saml:Audience>'
            . '</saml:AudienceRestriction>'
            . '</saml:Conditions>'
            . '<saml:AuthnStatement AuthnInstant="' . $issueInstant . '" SessionIndex="' . self::randomId() . '">'
            . '<saml:AuthnContext><saml:AuthnContextClassRef>'
            . 'urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport'
            . '</saml:AuthnContextClassRef></saml:AuthnContext>'
            . '</saml:AuthnStatement>'
            . $attributeStatement
            . '</saml:Assertion>'
            . '</samlp:Response>';
    }

    /**
     * SAML `xs:dateTime` in UTC.
     *
     * @param int $timestamp
     * @return string
     */
    private static function instant(int $timestamp): string
    {
        return gmdate('Y-m-d\TH:i:s\Z', $timestamp);
    }

    /**
     * Escape an XML attribute/text value.
     *
     * @param string $value
     * @return string
     */
    private static function e(string $value): string
    {
        return htmlspecialchars($value, ENT_XML1 | ENT_QUOTES, 'UTF-8');
    }

    /**
     * NCName-safe random ID.
     *
     * @return string
     */
    private static function randomId(): string
    {
        return '_' . bin2hex(random_bytes(16));
    }
}
