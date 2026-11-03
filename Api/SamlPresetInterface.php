<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Api;

/**
 * SAML provider preset registered into {@see \DmLab\AdminSso\Model\Saml\SamlPresetRegistry}.
 *
 * Branding only; the SAML protocol data comes from the `dmlab_admin_sso/saml/*` config.
 */
interface SamlPresetInterface
{
    /**
     * Stable machine code stored as the active provider (e.g. `saml`).
     */
    public function getCode(): string;

    /**
     * Human-readable provider name for the admin UI.
     */
    public function getLabel(): string;

    /**
     * Login-button label (e.g. `Sign in with SSO`).
     */
    public function getButtonLabel(): string;

    /**
     * URL of the login-button icon, or null when none is shipped.
     */
    public function getButtonIconUrl(): ?string;
}
