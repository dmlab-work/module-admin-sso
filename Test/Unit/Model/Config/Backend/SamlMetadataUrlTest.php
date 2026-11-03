<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Test\Unit\Model\Config\Backend;

use DmLab\AdminSso\Model\Config\Backend\SamlMetadataUrl;
use PHPUnit\Framework\Attributes\DataProvider;

class SamlMetadataUrlTest extends BackendModelTestCase
{
    private const NOT_HTTPS = 'IdP metadata URL: must be an absolute https URL.';
    private const FRAGMENT = 'IdP metadata URL: must not contain a fragment or credentials.';

    private function model(): SamlMetadataUrl
    {
        return new SamlMetadataUrl(...$this->args());
    }

    public function testValidUrlStoredTrimmed(): void
    {
        $url = 'https://kc.example/realms/magento/protocol/saml/descriptor';
        self::assertSame($url, $this->saved($this->model(), "  $url \n"));
    }

    public function testEntraUrlWithQueryAccepted(): void
    {
        $url = 'https://login.microsoftonline.com/tid/federationmetadata/2007-06/federationmetadata.xml'
            . '?appid=00000000-0000-0000-0000-000000000000';
        self::assertSame($url, $this->saved($this->model(), $url));
    }

    public function testBlankStoredEmpty(): void
    {
        self::assertSame('', $this->saved($this->model(), "  \n"));
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function invalidUrls(): array
    {
        return [
            'http' => ['http://kc.example/descriptor', self::NOT_HTTPS],
            'relative' => ['kc.example/descriptor', self::NOT_HTTPS],
            'no host' => ['https:///descriptor', self::NOT_HTTPS],
            'other scheme' => ['file:///etc/passwd', self::NOT_HTTPS],
            'whitespace' => ['https://kc.example/a b', self::NOT_HTTPS],
            'fragment' => ['https://kc.example/descriptor#x', self::FRAGMENT],
            'credentials' => ['https://user:pass@kc.example/descriptor', self::FRAGMENT],
        ];
    }

    #[DataProvider('invalidUrls')]
    public function testInvalidUrlRejected(string $url, string $message): void
    {
        $this->assertRejected($this->model(), $url, $message);
    }
}
