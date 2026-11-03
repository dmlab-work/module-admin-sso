<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Model\Saml;

/**
 * PEM checks over ext-openssl. Inline PEM only: OpenSSL would otherwise read `file://` paths.
 */
class Pem
{
    /**
     * Whether the value is a readable PEM X.509 certificate.
     *
     * @param string $pem
     */
    public function isCertificate(string $pem): bool
    {
        return $this->isPem($pem) && $this->call(static fn () => openssl_x509_read($pem)) !== false;
    }

    /**
     * Whether the value is a readable, unencrypted PEM private key.
     *
     * @param string $pem
     */
    public function isPrivateKey(string $pem): bool
    {
        return $this->isPem($pem) && $this->call(static fn () => openssl_pkey_get_private($pem)) !== false;
    }

    /**
     * Whether the private key belongs to the certificate.
     *
     * @param string $certificate
     * @param string $privateKey
     */
    public function keyMatchesCertificate(string $certificate, string $privateKey): bool
    {
        return $this->isPem($certificate) && $this->isPem($privateKey)
            && $this->call(static fn () => openssl_x509_check_private_key($certificate, $privateKey)) === true;
    }

    /**
     * Whether the value starts as an inline PEM block.
     *
     * @param string $value
     */
    private function isPem(string $value): bool
    {
        return str_starts_with(ltrim($value), '-----BEGIN ');
    }

    /**
     * Run an OpenSSL call with warnings muted and the error queue drained.
     *
     * @param callable $call
     * @return mixed
     */
    private function call(callable $call): mixed
    {
        set_error_handler(static fn (): bool => true);
        try {
            return $call();
        } finally {
            restore_error_handler();
            while (openssl_error_string() !== false) {
                // Drain so later OpenSSL users see no stale errors.
                continue;
            }
        }
    }
}
