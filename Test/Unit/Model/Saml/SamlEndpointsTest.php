<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Test\Unit\Model\Saml;

use DmLab\AdminSso\Model\Saml\SamlEndpoints;
use Magento\Backend\Model\UrlInterface as BackendUrlInterface;
use PHPUnit\Framework\TestCase;

class SamlEndpointsTest extends TestCase
{
    public function testUrlsAreBuiltWithoutSecretKey(): void
    {
        $backendUrl = $this->createMock(BackendUrlInterface::class);
        $backendUrl->expects($this->exactly(2))->method('getUrl')->willReturnCallback(
            function (string $route, array $params) {
                $this->assertSame(['_nosecret' => true], $params);

                return 'https://magento.loc/admin/' . $route . '/';
            }
        );
        $endpoints = new SamlEndpoints($backendUrl);

        $this->assertSame('https://magento.loc/admin/adminsso/saml/acs/', $endpoints->getAcsUrl());
        $this->assertSame('https://magento.loc/admin/adminsso/saml/metadata/', $endpoints->getMetadataUrl());
    }
}
