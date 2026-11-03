<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Test\Unit\Model\Config\Backend;

use DmLab\AdminSso\Model\Config\Backend\SamlCertificate;
use DmLab\AdminSso\Model\Saml\Pem;
use DmLab\AdminSso\Test\Unit\Helper\SamlConfigStubTrait;
use PHPUnit\Framework\Attributes\DataProvider;

class SamlCertificateTest extends BackendModelTestCase
{
    use SamlConfigStubTrait;

    private const INVALID = 'SP certificate: not a valid PEM X.509 certificate.';
    private const MISMATCH = 'SP certificate: does not match the stored SP private key; paste the matching key too.';

    private function model(?string $storedKey = null): SamlCertificate
    {
        $config = $this->samlConfig($storedKey === null ? [] : ['sp_private_key' => 'enc:' . $storedKey]);

        return new SamlCertificate(...$this->args([new Pem(), $config]));
    }

    public function testValidCertificateStoredTrimmed(): void
    {
        $cert = self::keyPair()['cert'];
        self::assertSame($cert, $this->saved($this->model(), "\n $cert \n\n"));
    }

    public function testBlankStoredEmpty(): void
    {
        self::assertSame('', $this->saved($this->model(), "  "));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function invalidCertificates(): array
    {
        return [
            'garbage' => ['not a certificate'],
            'broken body' => ["-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"],
            'file path' => ['file:///etc/ssl/cert.pem'],
        ];
    }

    #[DataProvider('invalidCertificates')]
    public function testInvalidCertificateRejected(string $value): void
    {
        $this->assertRejected($this->model(), $value, self::INVALID);
        self::assertFalse(openssl_error_string(), 'OpenSSL error queue drained');
    }

    public function testPrivateKeyIsNotACertificate(): void
    {
        $this->assertRejected($this->model(), self::keyPair()['key'], self::INVALID);
    }

    public function testCertificateMatchingTheStoredKeySaves(): void
    {
        $pair = self::keyPair();
        $model = $this->model($pair['key']);

        self::assertSame($pair['cert'], $this->saved($model, $pair['cert'], ['sp_private_key' => '******']));
    }

    public function testCertificateNotMatchingTheStoredKeyRejected(): void
    {
        $model = $this->model(self::keyPair()['key']);

        $this->assertRejected($model, self::keyPair('other')['cert'], self::MISMATCH, ['sp_private_key' => '******']);
    }

    public function testStoredKeyCheckedWhenKeyNotPosted(): void
    {
        // bin/magento config:set posts no sibling fields.
        $this->assertRejected($this->model(self::keyPair()['key']), self::keyPair('other')['cert'], self::MISMATCH);
    }

    public function testNewKeyOrClearedKeySkipsTheStoredKeyCheck(): void
    {
        $other = self::keyPair('other');
        foreach ([$other['key'], ''] as $postedKey) {
            $model = $this->model(self::keyPair()['key']);
            self::assertSame($other['cert'], $this->saved($model, $other['cert'], ['sp_private_key' => $postedKey]));
        }
    }
}
