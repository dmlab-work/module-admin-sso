<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Test\Unit\Helper;

use DmLab\AdminSso\Model\Saml\SamlConfig;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\Encryption\EncryptorInterface;

trait SamlConfigStubTrait
{
    /**
     * Real SamlConfig over stubbed config; the private key is stored as `enc:<pem>`.
     *
     * @param array<string,mixed> $values field → raw value
     */
    protected function samlConfig(array $values): SamlConfig
    {
        $raw = [];
        foreach ($values as $field => $value) {
            $raw[SamlConfig::BASE_PATH . '/' . $field] = $value;
        }
        $scopeConfig = $this->createStub(ScopeConfigInterface::class);
        $scopeConfig->method('getValue')->willReturnCallback(static fn (string $path) => $raw[$path] ?? null);
        $scopeConfig->method('isSetFlag')->willReturnCallback(static fn (string $path) => (bool)($raw[$path] ?? 0));

        $encryptor = $this->createStub(EncryptorInterface::class);
        $encryptor->method('decrypt')->willReturnCallback(
            static fn (string $v) => str_starts_with($v, 'enc:') ? substr($v, 4) : ''
        );

        return new SamlConfig($scopeConfig, $encryptor);
    }
}
