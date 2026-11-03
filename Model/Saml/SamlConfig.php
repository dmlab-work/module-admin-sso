<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Model\Saml;

use DmLab\AdminSso\Model\Config\Source\NameIdFormat;
use DmLab\AdminSso\Model\Config\Source\SamlMetadataSource;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\Encryption\EncryptorInterface;

/**
 * Typed reader over `dmlab_admin_sso/saml/*` (default scope). Blank strings read as null.
 */
class SamlConfig
{
    public const BASE_PATH = 'dmlab_admin_sso/saml';

    public const FIELD_DISPLAY_NAME = 'display_name';
    public const FIELD_IDP_METADATA_SOURCE = 'idp_metadata_source';
    public const FIELD_IDP_METADATA_URL = 'idp_metadata_url';
    public const FIELD_IDP_METADATA_XML = 'idp_metadata_xml';
    public const FIELD_IDP_ENTITY_ID = 'idp_entity_id';
    public const FIELD_SP_ENTITY_ID = 'sp_entity_id';
    public const FIELD_NAME_ID_FORMAT = 'name_id_format';
    public const FIELD_SP_CERTIFICATE = 'sp_certificate';
    public const FIELD_SP_PRIVATE_KEY = 'sp_private_key';
    public const FIELD_SIGN_AUTHN_REQUESTS = 'sign_authn_requests';
    public const FIELD_REQUIRE_ENCRYPTED_ASSERTIONS = 'require_encrypted_assertions';
    public const FIELD_EMAIL_ATTRIBUTE = 'email_attribute';
    public const FIELD_NAME_ATTRIBUTE = 'name_attribute';
    public const FIELD_GROUPS_ATTRIBUTE = 'groups_attribute';
    public const FIELD_SUBJECT_ATTRIBUTE = 'subject_attribute';
    public const FIELD_TRUST_EMAIL = 'trust_email';
    public const FIELD_ALLOW_IDP_INITIATED = 'allow_idp_initiated';

    /**
     * @param ScopeConfigInterface $scopeConfig
     * @param EncryptorInterface $encryptor
     */
    public function __construct(
        private readonly ScopeConfigInterface $scopeConfig,
        private readonly EncryptorInterface $encryptor
    ) {
    }

    /**
     * Name shown on the sign-in button, or null when unset.
     */
    public function getDisplayName(): ?string
    {
        return $this->read(self::FIELD_DISPLAY_NAME);
    }

    /**
     * IdP metadata source: {@see SamlMetadataSource::URL} (default) or {@see SamlMetadataSource::XML}.
     */
    public function getIdpMetadataSource(): string
    {
        return $this->read(self::FIELD_IDP_METADATA_SOURCE) === SamlMetadataSource::XML
            ? SamlMetadataSource::XML
            : SamlMetadataSource::URL;
    }

    /**
     * IdP metadata URL, or null when unset.
     */
    public function getIdpMetadataUrl(): ?string
    {
        return $this->read(self::FIELD_IDP_METADATA_URL);
    }

    /**
     * Pasted IdP metadata XML, or null when unset.
     */
    public function getIdpMetadataXml(): ?string
    {
        return $this->read(self::FIELD_IDP_METADATA_XML);
    }

    /**
     * IdP entity ID to pick from multi-IdP metadata, or null.
     */
    public function getIdpEntityId(): ?string
    {
        return $this->read(self::FIELD_IDP_ENTITY_ID);
    }

    /**
     * Configured SP entity ID, or null (callers default it to the SP metadata URL).
     */
    public function getSpEntityId(): ?string
    {
        return $this->read(self::FIELD_SP_ENTITY_ID);
    }

    /**
     * Requested NameID format; unspecified when unset.
     */
    public function getNameIdFormat(): string
    {
        return $this->read(self::FIELD_NAME_ID_FORMAT) ?? NameIdFormat::UNSPECIFIED;
    }

    /**
     * SP certificate (PEM), or null.
     */
    public function getSpCertificate(): ?string
    {
        return $this->read(self::FIELD_SP_CERTIFICATE);
    }

    /**
     * Decrypted SP private key (PEM), or null when unset or undecryptable.
     */
    public function getSpPrivateKey(): ?string
    {
        $encrypted = $this->read(self::FIELD_SP_PRIVATE_KEY);
        if ($encrypted === null) {
            return null;
        }
        $key = trim($this->encryptor->decrypt($encrypted));

        return $key === '' ? null : $key;
    }

    /**
     * Whether AuthnRequests are signed.
     */
    public function isSignAuthnRequests(): bool
    {
        return $this->flag(self::FIELD_SIGN_AUTHN_REQUESTS);
    }

    /**
     * Whether only encrypted assertions are accepted.
     */
    public function isRequireEncryptedAssertions(): bool
    {
        return $this->flag(self::FIELD_REQUIRE_ENCRYPTED_ASSERTIONS);
    }

    /**
     * Email attribute name, or null for the sso-core defaults.
     */
    public function getEmailAttribute(): ?string
    {
        return $this->read(self::FIELD_EMAIL_ATTRIBUTE);
    }

    /**
     * Display-name attribute name, or null for the sso-core defaults.
     */
    public function getNameAttribute(): ?string
    {
        return $this->read(self::FIELD_NAME_ATTRIBUTE);
    }

    /**
     * Groups attribute name, or null for the sso-core defaults.
     */
    public function getGroupsAttribute(): ?string
    {
        return $this->read(self::FIELD_GROUPS_ATTRIBUTE);
    }

    /**
     * Subject attribute name, or null for NameID.
     */
    public function getSubjectAttribute(): ?string
    {
        return $this->read(self::FIELD_SUBJECT_ATTRIBUTE);
    }

    /**
     * Whether the asserted email counts as verified.
     */
    public function isTrustEmail(): bool
    {
        return $this->flag(self::FIELD_TRUST_EMAIL);
    }

    /**
     * Whether unsolicited (IdP-initiated) responses are accepted.
     */
    public function isAllowIdpInitiated(): bool
    {
        return $this->flag(self::FIELD_ALLOW_IDP_INITIATED);
    }

    /**
     * Trimmed non-empty string value of a field, or null.
     *
     * @param string $field
     */
    private function read(string $field): ?string
    {
        $value = $this->scopeConfig->getValue(self::BASE_PATH . '/' . $field);
        $value = is_string($value) ? trim($value) : '';

        return $value === '' ? null : $value;
    }

    /**
     * Boolean value of a field.
     *
     * @param string $field
     */
    private function flag(string $field): bool
    {
        return $this->scopeConfig->isSetFlag(self::BASE_PATH . '/' . $field);
    }
}
