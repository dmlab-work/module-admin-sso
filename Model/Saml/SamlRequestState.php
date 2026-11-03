<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Model\Saml;

use DmLab\SsoCore\Api\Data\SamlRequestStateInterface;

/**
 * One-time SAML request state reloaded from the request-state cookie on the ACS.
 */
class SamlRequestState implements SamlRequestStateInterface
{
    /**
     * @param string $relayState
     * @param string $requestId
     * @param string $idpEntityId
     */
    public function __construct(
        private readonly string $relayState,
        private readonly string $requestId,
        private readonly string $idpEntityId
    ) {
    }

    /**
     * @inheritDoc
     */
    public function getRelayState(): string
    {
        return $this->relayState;
    }

    /**
     * @inheritDoc
     */
    public function getRequestId(): string
    {
        return $this->requestId;
    }

    /**
     * @inheritDoc
     */
    public function getIdpEntityId(): string
    {
        return $this->idpEntityId;
    }
}
