<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Test\Unit\Model\Saml\Session;

use DmLab\AdminSso\Model\Saml\SamlEndpoints;
use DmLab\AdminSso\Model\Saml\SamlRequestState;
use DmLab\AdminSso\Model\Saml\Session\RequestStateCookieStorage;
use Magento\Framework\App\DeploymentConfig;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\Encryption\Encryptor;
use Magento\Framework\Encryption\EncryptorInterface;
use Magento\Framework\Encryption\KeyValidator;
use Magento\Framework\Math\Random;
use Magento\Framework\Stdlib\Cookie\CookieMetadata;
use Magento\Framework\Stdlib\Cookie\CookieMetadataFactory;
use Magento\Framework\Stdlib\Cookie\PublicCookieMetadata;
use Magento\Framework\Stdlib\Cookie\SensitiveCookieMetadata;
use Magento\Framework\Stdlib\CookieManagerInterface;
use Magento\Framework\Stdlib\DateTime\DateTime;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class RequestStateCookieStorageTest extends TestCase
{
    private const ACS_HTTPS = 'https://magento.loc/admin/adminsso/saml/acs/';

    /** @var int fake clock (UTC timestamp) */
    private int $now = 1_700_000_000;

    /** @var CookieManagerInterface in-memory cookie jar */
    private CookieManagerInterface $cookies;

    /** @var EncryptorInterface real Magento encryptor with a test key */
    private EncryptorInterface $encryptor;

    protected function setUp(): void
    {
        $this->cookies = new class implements CookieManagerInterface {
            /** @var array<string,string> */
            public array $jar = [];
            /** @var CookieMetadata|null metadata of the last write or delete */
            public ?CookieMetadata $last = null;
            /** @var int */
            public int $deleted = 0;

            public function getCookie($name, $default = null)
            {
                return $this->jar[$name] ?? $default;
            }

            public function setSensitiveCookie($name, $value, ?SensitiveCookieMetadata $metadata = null)
            {
                $this->jar[$name] = $value;
                $this->last = $metadata;
            }

            public function setPublicCookie($name, $value, ?PublicCookieMetadata $metadata = null)
            {
                throw new \LogicException('The request state cookie must be sensitive.');
            }

            public function deleteCookie($name, ?CookieMetadata $metadata = null)
            {
                unset($this->jar[$name]);
                $this->last = $metadata;
                $this->deleted++;
            }
        };

        $deploymentConfig = $this->createStub(DeploymentConfig::class);
        $deploymentConfig->method('get')->willReturn(str_repeat('k', 32));
        $this->encryptor = new Encryptor(new Random(), $deploymentConfig, new KeyValidator());
    }

    /**
     * A new instance per call simulates a new HTTP request reading the browser's cookie.
     */
    private function storage(
        string $acsUrl = self::ACS_HTTPS,
        ?EncryptorInterface $encryptor = null
    ): RequestStateCookieStorage {
        $request = $this->createStub(RequestInterface::class);
        $factory = $this->createStub(CookieMetadataFactory::class);
        $factory->method('createSensitiveCookieMetadata')->willReturnCallback(
            static fn (array $metadata = []) => new SensitiveCookieMetadata($request, $metadata)
        );
        $endpoints = $this->createStub(SamlEndpoints::class);
        $endpoints->method('getAcsUrl')->willReturn($acsUrl);
        $dateTime = $this->createStub(DateTime::class);
        $dateTime->method('gmtTimestamp')->willReturnCallback(fn () => $this->now);

        return new RequestStateCookieStorage(
            $this->cookies,
            $factory,
            $encryptor ?? $this->encryptor,
            $endpoints,
            $dateTime
        );
    }

    private function state(string $relayState, string $idp = 'https://idp.example/saml'): SamlRequestState
    {
        return new SamlRequestState($relayState, 'ONELOGIN_' . $relayState, $idp);
    }

    private function cookieValue(): string
    {
        return $this->cookies->jar[RequestStateCookieStorage::COOKIE_NAME] ?? '';
    }

    public function testRoundTripAcrossRequestsConsumesOnce(): void
    {
        $this->storage()->save($this->state('relay-1'));

        $loaded = $this->storage()->consume('relay-1');

        self::assertNotNull($loaded);
        self::assertSame('relay-1', $loaded->getRelayState());
        self::assertSame('ONELOGIN_relay-1', $loaded->getRequestId());
        self::assertSame('https://idp.example/saml', $loaded->getIdpEntityId());
        self::assertNull($this->storage()->consume('relay-1'));
    }

    public function testValueIsEncrypted(): void
    {
        $this->storage()->save($this->state('relay-1'));

        self::assertStringStartsWith('0:' . Encryptor::CIPHER_AEAD_CHACHA20POLY1305 . ':', $this->cookieValue());
        self::assertStringNotContainsString('idp.example', base64_decode(explode(':', $this->cookieValue())[2]));
    }

    public function testSecondConsumeInSameRequestReturnsNull(): void
    {
        $storage = $this->storage();
        $storage->save($this->state('relay-1'));

        self::assertNotNull($storage->consume('relay-1'));
        self::assertNull($storage->consume('relay-1'));
    }

    public function testLastConsumedEntryDeletesTheCookie(): void
    {
        $this->storage()->save($this->state('relay-1'));
        $this->storage()->consume('relay-1');

        self::assertSame(1, $this->cookies->deleted);
        self::assertArrayNotHasKey(RequestStateCookieStorage::COOKIE_NAME, $this->cookies->jar);
        self::assertSame('/admin/adminsso/', $this->cookies->last->getPath());
        self::assertSame('None', $this->cookies->last->getSameSite());
    }

    public function testUnknownRelayStateKeepsOtherEntries(): void
    {
        $this->storage()->save($this->state('relay-1'));

        self::assertNull($this->storage()->consume('other'));
        self::assertNotNull($this->storage()->consume('relay-1'));
    }

    public function testEmptyRelayStateNeverMatches(): void
    {
        $this->storage()->save($this->state('relay-1'));

        self::assertNull($this->storage()->consume(''));
    }

    public function testExpiredEntryIsNotReturned(): void
    {
        $this->storage()->save($this->state('relay-1'));
        $this->now += RequestStateCookieStorage::TTL;
        $this->storage()->save($this->state('relay-2'));

        $this->now += 1;

        self::assertNull($this->storage()->consume('relay-1'));
        self::assertNotNull($this->storage()->consume('relay-2'));
    }

    public function testSavePrunesExpiredEntries(): void
    {
        $this->storage()->save($this->state('relay-1'));
        $this->now += RequestStateCookieStorage::TTL + 1;
        $this->storage()->save($this->state('relay-2'));
        $this->now -= RequestStateCookieStorage::TTL;

        self::assertNull($this->storage()->consume('relay-1'));
    }

    public function testKeepsTheNewestFivePending(): void
    {
        foreach (range(1, 6) as $i) {
            $this->storage()->save($this->state('relay-' . $i));
        }

        self::assertNull($this->storage()->consume('relay-1'));
        foreach (range(2, 6) as $i) {
            self::assertNotNull($this->storage()->consume('relay-' . $i), 'relay-' . $i);
        }
    }

    public function testResavingARelayStateMovesItToNewest(): void
    {
        foreach ([1, 2, 3, 4, 5, 1, 6] as $i) {
            $this->storage()->save($this->state('relay-' . $i));
        }

        self::assertNotNull($this->storage()->consume('relay-1'));
        self::assertNull($this->storage()->consume('relay-2'));
    }

    public function testTamperedValueYieldsNull(): void
    {
        $this->storage()->save($this->state('relay-1'));
        [$key, $cipher, $payload] = explode(':', $this->cookieValue(), 3);
        $raw = base64_decode($payload);
        $raw[20] = chr(ord($raw[20]) ^ 1);
        $this->cookies->jar[RequestStateCookieStorage::COOKIE_NAME] = $key . ':' . $cipher . ':' . base64_encode($raw);

        self::assertNull($this->storage()->consume('relay-1'));
    }

    public function testGarbageValueYieldsNull(): void
    {
        $this->cookies->jar[RequestStateCookieStorage::COOKIE_NAME] = 'not-encrypted';

        self::assertNull($this->storage()->consume('relay-1'));
    }

    /**
     * @return array<string,array{string}>
     */
    public static function nonAeadValues(): array
    {
        $aead = Encryptor::CIPHER_AEAD_CHACHA20POLY1305;

        return [
            'legacy cipher' => ['0:' . Encryptor::CIPHER_RIJNDAEL_256 . ':iv:data'],
            // Four parts decrypt as legacy CBC whatever cipher they advertise.
            'aead with iv' => ['0:' . $aead . ':iv:AAAA'],
            'not base64' => ['0:' . $aead . ':AA AA'],
            'trailing newline' => ['0:' . $aead . ":AAAA\n"],
        ];
    }

    #[DataProvider('nonAeadValues')]
    public function testNonAeadCiphertextIsNeverDecrypted(string $value): void
    {
        $encryptor = $this->createMock(EncryptorInterface::class);
        $encryptor->expects($this->never())->method('decrypt');
        $this->cookies->jar[RequestStateCookieStorage::COOKIE_NAME] = $value;

        self::assertNull($this->storage(self::ACS_HTTPS, $encryptor)->consume('relay-1'));
    }

    public function testDecryptExceptionYieldsNull(): void
    {
        $encryptor = $this->createStub(EncryptorInterface::class);
        $encryptor->method('decrypt')->willThrowException(new \RuntimeException('bad key'));
        $this->cookies->jar[RequestStateCookieStorage::COOKIE_NAME] = '0:3:AAAA';

        self::assertNull($this->storage(self::ACS_HTTPS, $encryptor)->consume('relay-1'));
    }

    public function testMalformedEntriesAreIgnored(): void
    {
        $this->cookies->jar[RequestStateCookieStorage::COOKIE_NAME] = $this->encryptor->encrypt((string)json_encode([
            'no-time' => ['r' => 'id', 'i' => 'idp'],
            'bad-id' => ['r' => 1, 'i' => 'idp', 't' => $this->now],
            'scalar' => 'x',
            'good' => ['r' => 'id', 'i' => 'idp', 't' => $this->now],
        ]));

        self::assertNull($this->storage()->consume('no-time'));
        self::assertNull($this->storage()->consume('bad-id'));
        self::assertNull($this->storage()->consume('scalar'));
        self::assertNotNull($this->storage()->consume('good'));
    }

    public function testCookieAttributesOnHttps(): void
    {
        $this->storage()->save($this->state('relay-1'));

        $metadata = $this->cookies->last;
        self::assertInstanceOf(SensitiveCookieMetadata::class, $metadata);
        self::assertTrue($metadata->getHttpOnly());
        self::assertTrue($metadata->getSecure());
        self::assertSame('None', $metadata->getSameSite());
        self::assertSame('/admin/adminsso/', $metadata->getPath());
        self::assertNull($metadata->getDomain());
        self::assertSame(RequestStateCookieStorage::TTL, $metadata->__toArray()[CookieMetadata::KEY_DURATION]);
        self::assertSame(600, RequestStateCookieStorage::TTL);
    }

    public function testCookieAttributesOnHttp(): void
    {
        $this->storage('http://localhost/index.php/backend/adminsso/saml/acs/')->save($this->state('relay-1'));

        $metadata = $this->cookies->last;
        self::assertTrue($metadata->getHttpOnly());
        self::assertFalse($metadata->getSecure());
        self::assertSame('Lax', $metadata->getSameSite());
        self::assertSame('/index.php/backend/adminsso/', $metadata->getPath());
    }

    public function testEncodedCookieFitsTheBrowserLimit(): void
    {
        $idp = 'https://idp.example/' . str_repeat('e', 255 - strlen('https://idp.example/'));
        foreach (range(1, RequestStateCookieStorage::MAX_PENDING) as $i) {
            $relayState = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
            $this->storage()->save(new SamlRequestState($relayState, 'ONELOGIN_' . bin2hex(random_bytes(20)), $idp));
        }

        $header = RequestStateCookieStorage::COOKIE_NAME . '=' . rawurlencode($this->cookieValue());
        self::assertLessThan(4000, strlen($header));
    }
}
