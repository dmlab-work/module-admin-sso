<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Test\Unit\Model\Config\Backend;

use Magento\Framework\App\Cache\TypeListInterface;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\Config\Value;
use Magento\Framework\Data\Collection\AbstractDb;
use Magento\Framework\Event\ManagerInterface;
use Magento\Framework\Exception\LocalizedException;
use Magento\Framework\Model\Context;
use Magento\Framework\Model\ResourceModel\AbstractResource;
use Magento\Framework\Registry;
use PHPUnit\Framework\TestCase;

abstract class BackendModelTestCase extends TestCase
{
    /** @var array<string, array{cert: string, key: string}> */
    private static array $keyPairs = [];

    /**
     * Arguments shared by every config value model, in constructor order.
     *
     * @param list<object> $dependencies inserted after the cache type list
     * @return list<mixed>
     */
    protected function args(array $dependencies = []): array
    {
        $context = $this->createStub(Context::class);
        $context->method('getEventDispatcher')->willReturn($this->createStub(ManagerInterface::class));

        return [
            $context,
            $this->createStub(Registry::class),
            $this->createStub(ScopeConfigInterface::class),
            $this->createStub(TypeListInterface::class),
            ...$dependencies,
            $this->createStub(AbstractResource::class),
            $this->createStub(AbstractDb::class),
            [],
        ];
    }

    /**
     * Run beforeSave() and return the value it leaves to persist.
     *
     * @param array<string, string> $fieldset
     */
    protected function saved(Value $model, string $value, array $fieldset = []): string
    {
        $model->setValue($value);
        $model->setData('fieldset_data', $fieldset);
        $model->beforeSave();

        return (string)$model->getValue();
    }

    /**
     * Assert beforeSave() rejects the value with exactly this message.
     *
     * @param array<string, string> $fieldset
     */
    protected function assertRejected(
        Value $model,
        string $value,
        string $message,
        array $fieldset = []
    ): LocalizedException {
        $model->setValue($value);
        $model->setData('fieldset_data', $fieldset);
        try {
            $model->beforeSave();
        } catch (LocalizedException $e) {
            self::assertSame($message, $e->getMessage());
            return $e;
        }
        self::fail('Expected LocalizedException');
    }

    /**
     * Runtime-generated RSA key pair with a self-signed certificate, cached per name.
     *
     * @return array{cert: string, key: string}
     */
    protected static function keyPair(string $name = 'sp'): array
    {
        if (!isset(self::$keyPairs[$name])) {
            $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
            self::assertNotFalse($key);
            $csr = openssl_csr_new(['commonName' => $name . '.example'], $key, ['digest_alg' => 'sha256']);
            self::assertNotFalse($csr);
            $x509 = openssl_csr_sign($csr, null, $key, 1, ['digest_alg' => 'sha256']);
            self::assertNotFalse($x509);
            openssl_x509_export($x509, $cert);
            openssl_pkey_export($key, $pem);
            self::$keyPairs[$name] = ['cert' => trim($cert), 'key' => trim($pem)];
        }

        return self::$keyPairs[$name];
    }
}
