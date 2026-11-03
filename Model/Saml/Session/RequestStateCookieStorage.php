<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Model\Saml\Session;

use DmLab\AdminSso\Model\Saml\SamlEndpoints;
use DmLab\AdminSso\Model\Saml\SamlRequestState;
use DmLab\SsoCore\Api\Data\SamlRequestStateInterface;
use DmLab\SsoCore\Api\SamlRequestStateStorageInterface;
use Magento\Framework\Encryption\Encryptor;
use Magento\Framework\Encryption\EncryptorInterface;
use Magento\Framework\Stdlib\Cookie\CookieMetadata;
use Magento\Framework\Stdlib\Cookie\CookieMetadataFactory;
use Magento\Framework\Stdlib\Cookie\SensitiveCookieMetadata;
use Magento\Framework\Stdlib\CookieManagerInterface;
use Magento\Framework\Stdlib\DateTime\DateTime;

/**
 * SAML request state in an encrypted, browser-bound cookie.
 *
 * The IdP POSTs to the ACS cross-site, so the `SameSite=Lax` admin session cookie is not sent there;
 * this cookie is `Secure; SameSite=None` instead. Its value is authenticated-encrypted JSON
 * `{relayState: {r: requestId, i: idpEntityId, t: createdAt}}`; consuming an entry removes it.
 */
class RequestStateCookieStorage implements SamlRequestStateStorageInterface
{
    public const COOKIE_NAME = 'dmlab_admin_sso_saml';

    /** Seconds a pending state stays valid (same as the OIDC state). */
    public const TTL = 600;

    /** Pending states kept per browser; bounds the cookie size. */
    public const MAX_PENDING = 5;

    private const ROUTE_PATH = '/adminsso/';

    /**
     * Exactly `key:cipher:base64`: legacy ciphers are malleable, and the decryptor treats any
     * four-part value as legacy CBC regardless of the advertised cipher.
     */
    private const AEAD_ENVELOPE = '#^\d+:' . Encryptor::CIPHER_AEAD_CHACHA20POLY1305 . ':[A-Za-z0-9+/]+={0,2}\z#';

    /** @var array<string,array{r:string,i:string,t:int}>|null states written in this request */
    private ?array $current = null;

    /**
     * @param CookieManagerInterface $cookieManager
     * @param CookieMetadataFactory $cookieMetadataFactory
     * @param EncryptorInterface $encryptor
     * @param SamlEndpoints $endpoints
     * @param DateTime $dateTime
     */
    public function __construct(
        private readonly CookieManagerInterface $cookieManager,
        private readonly CookieMetadataFactory $cookieMetadataFactory,
        private readonly EncryptorInterface $encryptor,
        private readonly SamlEndpoints $endpoints,
        private readonly DateTime $dateTime
    ) {
    }

    /**
     * @inheritDoc
     */
    public function save(SamlRequestStateInterface $state): void
    {
        $states = $this->load();
        unset($states[$state->getRelayState()]);
        $states[$state->getRelayState()] = [
            'r' => $state->getRequestId(),
            'i' => $state->getIdpEntityId(),
            't' => $this->now(),
        ];
        $this->write(array_slice($states, -self::MAX_PENDING, null, true));
    }

    /**
     * @inheritDoc
     */
    public function consume(string $relayState): ?SamlRequestStateInterface
    {
        $states = $this->load();
        $entry = $states[$relayState] ?? null;
        unset($states[$relayState]);
        $this->write($states);

        return $entry === null ? null : new SamlRequestState($relayState, $entry['r'], $entry['i']);
    }

    /**
     * Unexpired, well-formed entries from the cookie; anything unreadable counts as empty.
     *
     * @return array<string,array{r:string,i:string,t:int}>
     */
    private function load(): array
    {
        $states = $this->current ?? $this->decode((string)$this->cookieManager->getCookie(self::COOKIE_NAME, ''));
        $now = $this->now();

        return array_filter(
            $states,
            static fn (array $entry): bool => $entry['t'] + self::TTL >= $now
        );
    }

    /**
     * Decrypt and validate the cookie value.
     *
     * @param string $value
     * @return array<string,array{r:string,i:string,t:int}>
     */
    private function decode(string $value): array
    {
        if ($value === '' || !preg_match(self::AEAD_ENVELOPE, $value)) {
            return [];
        }
        try {
            $data = json_decode((string)$this->encryptor->decrypt($value), true);
        } catch (\Throwable $e) {
            return [];
        }
        if (!is_array($data)) {
            return [];
        }
        $states = [];
        foreach ($data as $relayState => $entry) {
            if (is_string($relayState) && $relayState !== '' && is_array($entry)
                && is_string($entry['r'] ?? null) && is_string($entry['i'] ?? null) && is_int($entry['t'] ?? null)
            ) {
                $states[$relayState] = ['r' => $entry['r'], 'i' => $entry['i'], 't' => $entry['t']];
            }
        }

        return $states;
    }

    /**
     * Rewrite the cookie, or delete it when nothing is pending.
     *
     * @param array<string,array{r:string,i:string,t:int}> $states
     */
    private function write(array $states): void
    {
        $this->current = $states;
        $metadata = $this->metadata();
        if ($states === []) {
            $this->cookieManager->deleteCookie(self::COOKIE_NAME, $metadata);
            return;
        }
        $this->cookieManager->setSensitiveCookie(
            self::COOKIE_NAME,
            $this->encryptor->encrypt((string)json_encode($states, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR)),
            $metadata
        );
    }

    /**
     * Host-only HttpOnly cookie scoped to the module's admin routes; cross-site capable on https.
     */
    private function metadata(): SensitiveCookieMetadata
    {
        $acsUrl = $this->endpoints->getAcsUrl();
        // phpcs:ignore Magento2.Functions.DiscouragedFunction
        $secure = strtolower((string)parse_url($acsUrl, PHP_URL_SCHEME)) === 'https';

        return $this->cookieMetadataFactory->createSensitiveCookieMetadata([
            CookieMetadata::KEY_PATH => $this->cookiePath($acsUrl),
            CookieMetadata::KEY_DURATION => self::TTL,
            CookieMetadata::KEY_HTTP_ONLY => true,
            CookieMetadata::KEY_SECURE => $secure,
        ])->setSameSite($secure ? 'None' : 'Lax');
    }

    /**
     * ACS URL path up to and including `/adminsso/`, so start and ACS share the cookie.
     *
     * @param string $acsUrl
     */
    private function cookiePath(string $acsUrl): string
    {
        $path = (string)parse_url($acsUrl, PHP_URL_PATH); // phpcs:ignore Magento2.Functions.DiscouragedFunction
        $pos = strpos($path, self::ROUTE_PATH);

        return $pos === false ? '/' : substr($path, 0, $pos + strlen(self::ROUTE_PATH));
    }

    /**
     * Current UTC timestamp.
     */
    private function now(): int
    {
        return (int)$this->dateTime->gmtTimestamp();
    }
}
