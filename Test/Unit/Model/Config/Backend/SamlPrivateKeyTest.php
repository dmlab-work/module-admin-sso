<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Test\Unit\Model\Config\Backend;

use DmLab\AdminSso\Model\Config\Backend\SamlPrivateKey;
use DmLab\AdminSso\Model\Saml\Pem;
use DmLab\AdminSso\Test\Unit\Helper\SamlConfigStubTrait;
use Magento\Framework\Encryption\EncryptorInterface;

class SamlPrivateKeyTest extends BackendModelTestCase
{
    use SamlConfigStubTrait;

    private function model(?string $storedCertificate = null): SamlPrivateKey
    {
        $encryptor = $this->createStub(EncryptorInterface::class);
        $encryptor->method('encrypt')->willReturnCallback(static fn (string $v): string => 'enc:' . $v);
        $encryptor->method('decrypt')->willReturnCallback(static fn (string $v): string => substr($v, 4));

        $config = $this->samlConfig($storedCertificate === null ? [] : ['sp_certificate' => $storedCertificate]);

        return new SamlPrivateKey(...$this->args([$encryptor, new Pem(), $config]));
    }

    private function certificate(): array
    {
        return ['sp_certificate' => self::keyPair()['cert']];
    }

    public function testMatchingKeyIsEncrypted(): void
    {
        $model = $this->model();
        $key = self::keyPair()['key'];

        self::assertSame('enc:' . $key, $this->saved($model, "\n$key\n", $this->certificate()));
        self::assertTrue($model->isSaveAllowed());
    }

    public function testMaskKeepsTheStoredValue(): void
    {
        $model = $this->model();

        $this->saved($model, SamlPrivateKey::MASK);

        self::assertFalse($model->isSaveAllowed());
    }

    public function testBlankClearsTheKey(): void
    {
        $model = $this->model();

        self::assertSame('', $this->saved($model, "  \n"));
        self::assertTrue($model->isSaveAllowed());
    }

    public function testMismatchedKeyRejected(): void
    {
        $this->assertRejected(
            $this->model(),
            self::keyPair('other')['key'],
            'SP private key: does not match the SP certificate.',
            $this->certificate()
        );
    }

    public function testMissingCertificateRejected(): void
    {
        $this->assertRejected(
            $this->model(),
            self::keyPair()['key'],
            'SP private key: the SP certificate is required.',
            ['sp_certificate' => '  ']
        );
    }

    public function testStoredCertificateUsedWhenNotPosted(): void
    {
        // bin/magento config:set posts no sibling fields.
        $pair = self::keyPair();

        self::assertSame('enc:' . $pair['key'], $this->saved($this->model($pair['cert']), $pair['key']));
        $this->assertRejected(
            $this->model($pair['cert']),
            self::keyPair('other')['key'],
            'SP private key: does not match the SP certificate.'
        );
    }

    public function testInvalidCertificateRejectedAsMismatch(): void
    {
        $this->assertRejected(
            $this->model(),
            self::keyPair()['key'],
            'SP private key: does not match the SP certificate.',
            ['sp_certificate' => 'file:///etc/ssl/cert.pem']
        );
    }

    public function testInvalidKeyRejected(): void
    {
        $broken = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----";
        foreach (['garbage', $broken, 'file:///k.pem'] as $value) {
            $this->assertRejected(
                $this->model(),
                $value,
                'SP private key: not a valid unencrypted PEM private key.',
                $this->certificate()
            );
        }
    }

    public function testPassphraseProtectedKeyRejected(): void
    {
        $key = openssl_pkey_get_private(self::keyPair()['key']);
        openssl_pkey_export($key, $protected, 'secret');

        $this->assertRejected(
            $this->model(),
            $protected,
            'SP private key: not a valid unencrypted PEM private key.',
            $this->certificate()
        );
    }

    public function testStoredKeyIsNeverRenderedByAfterLoad(): void
    {
        $model = $this->model();
        $model->setValue('enc:' . self::keyPair()['key']);

        $model->afterLoad();

        self::assertSame(SamlPrivateKey::MASK, $model->getValue());
    }

    public function testNoStoredKeyLoadsEmpty(): void
    {
        $model = $this->model();
        $model->setValue(null);

        $model->afterLoad();

        self::assertSame('', $model->getValue());
    }
}
