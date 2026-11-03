<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Test\Unit;

use DmLab\AdminSso\Block\Adminhtml\Login\Sso;
use DmLab\AdminSso\Controller\Adminhtml\Saml\Acs;
use DmLab\AdminSso\Controller\Adminhtml\Sso\Start;
use DmLab\AdminSso\Model\ActiveProviderResolver;
use DmLab\AdminSso\Model\AdminSessionCreator;
use DmLab\AdminSso\Model\Config;
use DmLab\AdminSso\Model\Config\Source\NameIdFormat;
use DmLab\AdminSso\Model\Config\Source\SamlMetadataSource;
use DmLab\AdminSso\Model\Oidc\AuthorizationStarter;
use DmLab\AdminSso\Model\Oidc\LogoutUrlResolver;
use DmLab\AdminSso\Model\PresetRegistry;
use DmLab\AdminSso\Model\RoleAssigner;
use DmLab\AdminSso\Model\Saml\AcsHandler;
use DmLab\AdminSso\Model\Saml\AttributeMapProvider;
use DmLab\AdminSso\Model\Saml\GenericSamlPreset;
use DmLab\AdminSso\Model\Saml\IdpMetadataProvider;
use DmLab\AdminSso\Model\Saml\LoginStarter;
use DmLab\AdminSso\Model\Saml\SamlConfig;
use DmLab\AdminSso\Model\Saml\SamlEndpoints;
use DmLab\AdminSso\Model\Saml\SamlPresetRegistry;
use DmLab\AdminSso\Model\Saml\Session\RequestStateCookieStorage;
use DmLab\AdminSso\Model\Saml\SpConfigProvider;
use DmLab\AdminSso\Model\Security\AdminSessionTracker;
use DmLab\AdminSso\Model\Session\IdpSessionStorage;
use DmLab\AdminSso\Model\TwoFactorAuth\IdpMfaPolicy;
use DmLab\AdminSso\Model\TwoFactorAuth\SessionGranter;
use DmLab\AdminSso\Model\UserProvisioner;
use DmLab\AdminSso\Plugin\Backend\EnforceSso;
use DmLab\AdminSso\Plugin\Backend\IdpLogout;
use DmLab\AdminSso\Test\Unit\Fixture\SamlKeys;
use DmLab\AdminSso\Test\Unit\Fixture\SamlResponseBuilder;
use DmLab\SsoCore\Api\SamlReplayGuardInterface;
use DmLab\SsoCore\Exception\SamlReplayException;
use DmLab\SsoCore\Model\Mapping\MappingEngine;
use DmLab\SsoCore\Model\Saml\AuthnRequestFactory;
use DmLab\SsoCore\Model\Saml\IdpMetadataClient;
use DmLab\SsoCore\Model\Saml\IdpMetadataParser;
use DmLab\SsoCore\Model\Saml\ResponseValidator;
use DmLab\SsoCore\Model\Saml\SamlIdentityFactory;
use DmLab\SsoCore\Model\Saml\SettingsFactory;
use DmLab\SsoCore\Model\Saml\SpMetadataBuilder;
use Magento\Authorization\Model\Role;
use Magento\Authorization\Model\RoleFactory;
use Magento\Backend\App\Action\Context as ActionContext;
use Magento\Backend\Controller\Adminhtml\Auth\Logout;
use Magento\Backend\Model\Auth\Session as AuthSession;
use Magento\Backend\Model\UrlInterface as BackendUrlInterface;
use Magento\Backend\Model\View\Result\Redirect;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\DeploymentConfig;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\Controller\Result\Redirect as CoreRedirect;
use Magento\Framework\Controller\Result\RedirectFactory;
use Magento\Framework\Encryption\Encryptor;
use Magento\Framework\Encryption\EncryptorInterface;
use Magento\Framework\Encryption\KeyValidator;
use Magento\Framework\Escaper;
use Magento\Framework\Event\ManagerInterface as EventManager;
use Magento\Framework\Exception\AuthenticationException;
use Magento\Framework\Math\Random;
use Magento\Framework\Message\ManagerInterface as MessageManager;
use Magento\Framework\Module\Manager as ModuleManager;
use Magento\Framework\ObjectManagerInterface;
use Magento\Framework\Stdlib\Cookie\CookieMetadata;
use Magento\Framework\Stdlib\Cookie\CookieMetadataFactory;
use Magento\Framework\Stdlib\Cookie\PublicCookieMetadata;
use Magento\Framework\Stdlib\Cookie\SensitiveCookieMetadata;
use Magento\Framework\Stdlib\CookieManagerInterface;
use Magento\Framework\Stdlib\DateTime\DateTime;
use Magento\Framework\TestFramework\Unit\Helper\ObjectManager;
use Magento\Framework\View\Element\Template\Context as TemplateContext;
use Magento\TwoFactorAuth\Api\TfaSessionInterface;
use Magento\User\Model\ResourceModel\User as UserResource;
use Magento\User\Model\ResourceModel\User\Collection;
use Magento\User\Model\ResourceModel\User\CollectionFactory as UserCollectionFactory;
use Magento\User\Model\User;
use Magento\User\Model\UserFactory;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;

/**
 * SAML admin login end to end: the real sso-core SAML engine and this module's real classes, with only Magento
 * persistence, session, cookies and the replay table stubbed. Responses are signed at runtime.
 */
class SamlAcceptanceFlowTest extends TestCase
{
    private const ADMIN_URL = 'https://magento.loc/admin/';
    private const ACS_URL = self::ADMIN_URL . SamlEndpoints::ACS_ROUTE . '/';
    private const METADATA_URL = self::ADMIN_URL . SamlEndpoints::METADATA_ROUTE . '/';
    private const STARTUP_PAGE = 'admin/dashboard/index';
    private const LOGIN_PATH = 'adminhtml/auth/login';
    private const IDP_ENTITY_ID = 'https://keycloak.example/realms/magento';
    private const IDP_SSO_URL = self::IDP_ENTITY_ID . '/protocol/saml';
    private const SUBJECT = 'f3b1c2d4-5e6f-4a7b-8c9d-0e1f2a3b4c5d';
    private const EMAIL = 'jane.doe@example.com';
    private const ADMIN_ROLE_ID = '5';
    private const SAML_PATH = SamlConfig::BASE_PATH . '/';

    /** @var array<string,mixed> */
    private array $configValues = [];

    /** @var EncryptorInterface */
    private EncryptorInterface $encryptor;

    /** @var CookieManagerInterface in-memory browser cookie jar */
    private CookieManagerInterface $cookies;

    /** @var SamlReplayGuardInterface */
    private SamlReplayGuardInterface $replayGuard;

    /** @var UserResource in-memory `admin_user` table */
    private UserResource $userResource;

    /** @var array<int,array<string,mixed>> `admin_user` rows by user_id */
    private array $rows = [];

    /** @var array<string,mixed> admin session storage */
    private array $sessionData = [];

    /** @var string[] session side effects in order */
    private array $sessionLog = [];

    /** @var array{path?:string,url?:string} last controller redirect */
    private array $redirect = [];

    /** @var string[] */
    private array $errors = [];

    /** @var string[] */
    private array $warnings = [];

    protected function setUp(): void
    {
        // Mirrors Magento\Framework\App\ErrorHandler: every reported E_* becomes an exception.
        set_error_handler(static function (int $severity, string $message, string $file, int $line): bool {
            if (($severity & error_reporting()) === 0) {
                return false;
            }
            throw new \ErrorException($message, 0, $severity, $file, $line);
        });

        $deploymentConfig = $this->createStub(DeploymentConfig::class);
        $deploymentConfig->method('get')->willReturn(str_repeat('k', 32));
        $this->encryptor = new Encryptor(new Random(), $deploymentConfig, new KeyValidator());

        $this->configValues = [
            Config::XML_PATH_ENABLED => '1',
            ActiveProviderResolver::XML_PATH_ACTIVE_PROVIDER => GenericSamlPreset::CODE,
            Config::XML_PATH_GROUP_ROLE_MAP => 'magento-admins=' . self::ADMIN_ROLE_ID,
            // IdP MFA trust must not skip Magento 2FA for SAML: there are no claims to trust.
            Config::XML_PATH_TRUST_IDP_MFA => '1',
            Config::XML_PATH_BREAK_GLASS => '1',
            Config::XML_PATH_BREAK_GLASS_USERNAMES => 'admin',
            self::SAML_PATH . SamlConfig::FIELD_DISPLAY_NAME => 'Keycloak',
            self::SAML_PATH . SamlConfig::FIELD_IDP_METADATA_SOURCE => SamlMetadataSource::XML,
            self::SAML_PATH . SamlConfig::FIELD_IDP_METADATA_XML
                => SamlResponseBuilder::idpMetadata(self::IDP_ENTITY_ID, self::IDP_SSO_URL),
            self::SAML_PATH . SamlConfig::FIELD_NAME_ID_FORMAT => NameIdFormat::PERSISTENT,
        ];
        $this->cookies = $this->cookieJar();
        $this->replayGuard = $this->replayGuard();
        $this->userResource = $this->userTable();
    }

    protected function tearDown(): void
    {
        restore_error_handler();
    }

    public function testSpInitiatedLoginProvisionsAdminWithGroupRole(): void
    {
        $block = $this->loginBlock();
        self::assertTrue($block->isAvailable());
        self::assertSame('Sign in with Keycloak', $block->getButtonLabel());

        $request = $this->start();
        self::assertStringStartsWith(self::IDP_SSO_URL . '?SAMLRequest=', $request['url']);
        self::assertSame(self::ACS_URL, $request['acs']);
        self::assertSame(self::METADATA_URL, $request['issuer']);
        $this->assertStateCookieSet();

        $this->acs($this->response()->inResponseTo($request['id'])->build(), $request['relayState']);

        self::assertSame(['path' => self::STARTUP_PAGE], $this->redirect);
        self::assertSame([], $this->errors);
        $admin = $this->onlyAdmin();
        self::assertSame(self::IDP_ENTITY_ID, $admin[UserProvisioner::ISSUER_FIELD]);
        self::assertSame(self::SUBJECT, $admin[UserProvisioner::SUBJECT_FIELD]);
        self::assertSame(self::EMAIL, $admin['email']);
        self::assertSame('jane.doe', $admin['username']);
        self::assertSame('Jane', $admin['firstname']);
        self::assertSame('Doe', $admin['lastname']);
        self::assertSame((int)self::ADMIN_ROLE_ID, $admin['role_id']);
        // Signed in without claims: Magento 2FA still applies and no IdP session is kept.
        self::assertSame(
            ['setUser:jane.doe', 'processLogin', 'recordLogin', 'event:backend_auth_user_login_success', 'tracker'],
            $this->sessionLog
        );
        self::assertArrayNotHasKey(RequestStateCookieStorage::COOKIE_NAME, $this->cookies->jar);

        $enforceSso = new EnforceSso($this->config(), $this->userResource);
        try {
            $enforceSso->beforeAuthenticate($this->createStub(User::class), 'jane.doe', 'password');
            self::fail('A SAML-linked admin must not sign in with a password.');
        } catch (AuthenticationException $e) {
            self::assertStringContainsString('requires SSO', $e->getMessage());
        }
        $this->configValues[Config::XML_PATH_ENFORCE_SSO] = '1';
        self::assertSame(
            ['admin', 'password'],
            $enforceSso->beforeAuthenticate($this->createStub(User::class), 'admin', 'password')
        );

        $coreRedirect = $this->createMock(CoreRedirect::class);
        $coreRedirect->expects(self::never())->method('setUrl');
        $logoutResolver = $this->createMock(LogoutUrlResolver::class);
        $logoutResolver->expects(self::never())->method('resolve');
        $logout = new IdpLogout(new IdpSessionStorage($this->authSession()), $logoutResolver);
        self::assertSame(
            $coreRedirect,
            $logout->aroundExecute($this->createStub(Logout::class), static fn () => $coreRedirect)
        );
    }

    public function testEncryptedAssertionAndSignedRequest(): void
    {
        $this->configValues += [
            self::SAML_PATH . SamlConfig::FIELD_SP_CERTIFICATE => SamlKeys::certificate(SamlKeys::SP),
            self::SAML_PATH . SamlConfig::FIELD_SP_PRIVATE_KEY
                => $this->encryptor->encrypt(SamlKeys::privateKey(SamlKeys::SP)),
            self::SAML_PATH . SamlConfig::FIELD_SIGN_AUTHN_REQUESTS => '1',
            self::SAML_PATH . SamlConfig::FIELD_REQUIRE_ENCRYPTED_ASSERTIONS => '1',
        ];

        $request = $this->start();
        parse_str((string)parse_url($request['url'], PHP_URL_QUERY), $query);
        self::assertSame('http://www.w3.org/2001/04/xmldsig-more#rsa-sha256', $query['SigAlg'] ?? null);
        self::assertNotEmpty($query['Signature'] ?? null);

        $this->acs($this->response()->inResponseTo($request['id'])->build(), $request['relayState']);
        $this->assertRejected('encryption_required');

        $request = $this->start();
        $this->acs(
            $this->response()->inResponseTo($request['id'])->encryptTo(SamlKeys::SP)->build(),
            $request['relayState']
        );

        self::assertSame(['path' => self::STARTUP_PAGE], $this->redirect);
        self::assertSame(self::SUBJECT, $this->onlyAdmin()[UserProvisioner::SUBJECT_FIELD]);
    }

    public function testPublishedSpMetadataMatchesWhatTheAcsChecks(): void
    {
        $this->configValues += [
            self::SAML_PATH . SamlConfig::FIELD_SP_CERTIFICATE => SamlKeys::certificate(SamlKeys::SP),
            self::SAML_PATH . SamlConfig::FIELD_SP_PRIVATE_KEY
                => $this->encryptor->encrypt(SamlKeys::privateKey(SamlKeys::SP)),
        ];
        $doc = new \DOMDocument();
        self::assertTrue($doc->loadXML(
            (new SpMetadataBuilder(new SettingsFactory()))->build($this->spConfigProvider()->get())
        ));
        $md = 'urn:oasis:names:tc:SAML:2.0:metadata';

        self::assertSame(self::METADATA_URL, $doc->documentElement->getAttribute('entityID'));
        $acs = $doc->getElementsByTagNameNS($md, 'AssertionConsumerService')->item(0);
        self::assertSame(self::ACS_URL, $acs?->getAttribute('Location'));
        self::assertGreaterThan(0, $doc->getElementsByTagNameNS($md, 'KeyDescriptor')->length);
    }

    public function testReplayedPostIsRejected(): void
    {
        $request = $this->start();
        $response = $this->response()->inResponseTo($request['id'])->build();
        $this->acs($response, $request['relayState']);
        self::assertSame(['path' => self::STARTUP_PAGE], $this->redirect);

        $this->acs($response, $request['relayState']);

        // The request state was consumed, so the replay reads as unsolicited.
        $this->assertRejected('unsolicited_response');
        self::assertCount(1, $this->rows);
    }

    public function testReplayWithRestoredStateCookieHitsTheReplayGuard(): void
    {
        $request = $this->start();
        $stateCookies = $this->cookies->jar;
        $response = $this->response()->inResponseTo($request['id'])->build();
        $this->acs($response, $request['relayState']);
        self::assertSame(['path' => self::STARTUP_PAGE], $this->redirect);

        // The state lives client-side: an attacker holding the old cookie can restore it.
        $this->cookies->jar = $stateCookies;
        $this->acs($response, $request['relayState']);

        $this->assertRejected(SamlReplayException::REASON);
        self::assertCount(1, $this->rows);
    }

    public function testIdpInitiatedIsRejectedWhileSwitchIsOff(): void
    {
        $this->acs($this->response()->build(), '');

        $this->assertRejected('unsolicited_response');
        self::assertSame([], $this->rows);
    }

    public function testIdpInitiatedIsAcceptedWhenSwitchIsOnAndIgnoresRelayState(): void
    {
        $this->configValues[self::SAML_PATH . SamlConfig::FIELD_ALLOW_IDP_INITIATED] = '1';
        $response = $this->response()->build();

        $this->acs($response, 'https://evil.example/phish');

        self::assertSame(['path' => self::STARTUP_PAGE], $this->redirect);
        self::assertSame(self::SUBJECT, $this->onlyAdmin()[UserProvisioner::SUBJECT_FIELD]);

        $this->acs($response, '');

        $this->assertRejected(SamlReplayException::REASON);
        self::assertCount(1, $this->rows);
    }

    public function testTamperedOrForeignSignedResponseIsRejected(): void
    {
        $request = $this->start();
        $tampered = $this->response()->inResponseTo($request['id'])->tamper(static function (\DOMDocument $doc) {
            $doc->getElementsByTagNameNS('urn:oasis:names:tc:SAML:2.0:assertion', 'NameID')->item(0)
                ->nodeValue = 'someone-else';
        })->build();

        $this->acs($tampered, $request['relayState']);
        $this->assertRejected('invalid_signature');

        $request = $this->start();
        $this->acs(
            $this->response()->inResponseTo($request['id'])->signWith(SamlKeys::ATTACKER)->build(),
            $request['relayState']
        );
        $this->assertRejected('invalid_signature');
        self::assertSame([], $this->rows);
    }

    public function testEntraGroupsOverageIsRefusedBeforeProvisioning(): void
    {
        $this->configValues[Config::XML_PATH_DEFAULT_ROLE] = '1';
        $request = $this->start();
        $response = $this->response()
            ->inResponseTo($request['id'])
            ->attribute(
                SamlIdentityFactory::GROUPS_OVERAGE_ATTRIBUTE,
                'https://graph.windows.net/tenant/users/' . self::SUBJECT . '/getMemberObjects'
            )
            ->build();

        $this->acs($response, $request['relayState']);

        self::assertSame(['path' => self::LOGIN_PATH], $this->redirect);
        self::assertCount(1, $this->errors);
        self::assertStringContainsString('too many groups', $this->errors[0]);
        self::assertSame([], $this->rows);
        self::assertSame([], $this->sessionLog);
    }

    public function testUnmappedGroupsWithoutDefaultRoleCreateNothing(): void
    {
        $request = $this->start();
        $response = $this->response(['engineering'])->inResponseTo($request['id'])->build();

        $this->acs($response, $request['relayState']);

        self::assertSame(['path' => self::LOGIN_PATH], $this->redirect);
        self::assertSame(
            ['No admin role is mapped for your identity provider groups. Contact your administrator.'],
            $this->errors
        );
        self::assertSame([], $this->rows);
        self::assertSame([], $this->sessionLog);
    }

    /**
     * Keycloak-style response for the configured IdP and SP.
     *
     * @param string[] $groups
     */
    private function response(array $groups = ['magento-admins', 'staff']): SamlResponseBuilder
    {
        return (new SamlResponseBuilder(self::IDP_ENTITY_ID, self::METADATA_URL, self::ACS_URL))
            ->nameId(self::SUBJECT)
            ->attribute('email', self::EMAIL)
            ->attribute('givenName', 'Jane')
            ->attribute('surname', 'Doe')
            ->attribute('groups', ...$groups);
    }

    /**
     * Click "Sign in with …": run the start controller and decode the AuthnRequest it redirects to.
     *
     * @return array{url:string,relayState:string,id:string,acs:string,issuer:string}
     */
    private function start(): array
    {
        $this->resetRequest();
        $resolver = $this->resolver();
        $loginStarter = new LoginStarter(
            $this->config(),
            $resolver,
            $this->spConfigProvider(),
            $this->idpMetadataProvider(),
            new AuthnRequestFactory(new SettingsFactory()),
            $this->stateStorage()
        );
        $controller = new Start(
            $this->context([]),
            $this->createStub(AuthorizationStarter::class),
            $this->logger(),
            $resolver,
            $loginStarter
        );

        $controller->execute();

        self::assertSame([], $this->errors);
        $url = $this->redirect['url'] ?? '';
        parse_str((string)parse_url($url, PHP_URL_QUERY), $query);
        $xml = gzinflate((string)base64_decode((string)($query['SAMLRequest'] ?? ''), true));
        $doc = new \DOMDocument();
        self::assertTrue($doc->loadXML((string)$xml));
        $root = $doc->documentElement;

        return [
            'url' => $url,
            'relayState' => (string)($query['RelayState'] ?? ''),
            'id' => $root->getAttribute('ID'),
            'acs' => $root->getAttribute('AssertionConsumerServiceURL'),
            'issuer' => (string)$doc->getElementsByTagNameNS('urn:oasis:names:tc:SAML:2.0:assertion', 'Issuer')
                ->item(0)?->textContent,
        ];
    }

    /**
     * The IdP posts back: run the ACS controller as a fresh request.
     *
     * @param string $samlResponse
     * @param string $relayState
     */
    private function acs(string $samlResponse, string $relayState): void
    {
        $this->resetRequest();
        $config = $this->config();
        $resolver = $this->resolver();
        $samlConfig = $this->samlConfig();
        $backendUrl = $this->createStub(BackendUrlInterface::class);
        $backendUrl->method('getStartupPageUrl')->willReturn(self::STARTUP_PAGE);
        $escaper = $this->createStub(Escaper::class);
        $escaper->method('escapeHtml')->willReturnCallback(static fn ($value): string => htmlspecialchars($value));

        $controller = new Acs(
            $this->context(['SAMLResponse' => $samlResponse, 'RelayState' => $relayState]),
            new AcsHandler(
                $config,
                $resolver,
                $this->stateStorage(),
                $this->spConfigProvider(),
                $this->idpMetadataProvider(),
                new ResponseValidator(new SettingsFactory(), $this->replayGuard),
                new SamlIdentityFactory(),
                new AttributeMapProvider($samlConfig)
            ),
            $this->userProvisioner(),
            new RoleAssigner($config, new MappingEngine(), $this->userResource, $this->roleFactory()),
            $this->sessionCreator($config),
            $backendUrl,
            $escaper,
            $this->logger()
        );

        self::assertTrue($controller->_processUrlKeys());
        $controller->execute();
    }

    private function resetRequest(): void
    {
        $this->redirect = [];
        $this->errors = [];
        $this->warnings = [];
    }

    /**
     * Assert the last ACS call was rejected by sso-core with the given reason.
     *
     * @param string $reason
     */
    private function assertRejected(string $reason): void
    {
        self::assertSame(['path' => self::LOGIN_PATH], $this->redirect);
        self::assertSame(
            ['The SAML sign-in was rejected (' . $reason . '). Please try again or contact your administrator.'],
            $this->errors
        );
        self::assertCount(1, $this->warnings);
        self::assertStringStartsWith('Admin SSO: SAML response rejected: ' . $reason . ': ', $this->warnings[0]);
    }

    private function assertStateCookieSet(): void
    {
        self::assertArrayHasKey(RequestStateCookieStorage::COOKIE_NAME, $this->cookies->jar);
        $metadata = $this->cookies->last;
        self::assertInstanceOf(SensitiveCookieMetadata::class, $metadata);
        self::assertTrue($metadata->getSecure());
        self::assertTrue($metadata->getHttpOnly());
        self::assertSame('None', $metadata->getSameSite());
        self::assertSame('/admin/adminsso/', $metadata->getPath());
    }

    /**
     * The single `admin_user` row.
     *
     * @return array<string,mixed>
     */
    private function onlyAdmin(): array
    {
        self::assertCount(1, $this->rows);

        return (array)reset($this->rows);
    }

    private function scopeConfig(): ScopeConfigInterface
    {
        $scopeConfig = $this->createStub(ScopeConfigInterface::class);
        $scopeConfig->method('getValue')->willReturnCallback(fn (string $path) => $this->configValues[$path] ?? null);
        $scopeConfig->method('isSetFlag')
            ->willReturnCallback(fn (string $path): bool => (bool)($this->configValues[$path] ?? false));

        return $scopeConfig;
    }

    private function config(): Config
    {
        return new Config($this->scopeConfig(), $this->encryptor);
    }

    private function samlConfig(): SamlConfig
    {
        return new SamlConfig($this->scopeConfig(), $this->encryptor);
    }

    private function resolver(): ActiveProviderResolver
    {
        return new ActiveProviderResolver(
            $this->scopeConfig(),
            new PresetRegistry([]),
            new SamlPresetRegistry([GenericSamlPreset::CODE => new GenericSamlPreset($this->samlConfig())])
        );
    }

    private function endpoints(): SamlEndpoints
    {
        $backendUrl = $this->createStub(BackendUrlInterface::class);
        $backendUrl->method('getUrl')->willReturnCallback(
            static fn (string $route): string => self::ADMIN_URL . $route . '/'
        );

        return new SamlEndpoints($backendUrl);
    }

    private function spConfigProvider(): SpConfigProvider
    {
        return new SpConfigProvider($this->samlConfig(), $this->endpoints());
    }

    private function idpMetadataProvider(): IdpMetadataProvider
    {
        return new IdpMetadataProvider(
            $this->samlConfig(),
            $this->createStub(IdpMetadataClient::class),
            new IdpMetadataParser(),
            $this->logger()
        );
    }

    /**
     * A new storage per request reads the browser's cookie afresh.
     */
    private function stateStorage(): RequestStateCookieStorage
    {
        $request = $this->createStub(RequestInterface::class);
        $metadataFactory = $this->createStub(CookieMetadataFactory::class);
        $metadataFactory->method('createSensitiveCookieMetadata')->willReturnCallback(
            static fn (array $metadata = []) => new SensitiveCookieMetadata($request, $metadata)
        );
        $dateTime = $this->createStub(DateTime::class);
        $dateTime->method('gmtTimestamp')->willReturnCallback(static fn (): int => time());

        return new RequestStateCookieStorage(
            $this->cookies,
            $metadataFactory,
            $this->encryptor,
            $this->endpoints(),
            $dateTime
        );
    }

    private function loginBlock(): Sso
    {
        return (new ObjectManager($this))->getObject(Sso::class, [
            'context' => $this->createStub(TemplateContext::class),
            'config' => $this->config(),
            'activeProviderResolver' => $this->resolver(),
            'backendUrl' => $this->createStub(BackendUrlInterface::class),
        ]);
    }

    /**
     * Backend action context recording the redirect and error messages.
     *
     * @param array<string,string> $params
     */
    private function context(array $params): ActionContext
    {
        $request = $this->createStub(RequestInterface::class);
        $request->method('getParam')->willReturnCallback(static fn (string $name) => $params[$name] ?? null);

        $redirect = $this->createStub(Redirect::class);
        $redirect->method('setPath')->willReturnCallback(function (string $path) use ($redirect) {
            $this->redirect = ['path' => $path];
            return $redirect;
        });
        $redirect->method('setUrl')->willReturnCallback(function (string $url) use ($redirect) {
            $this->redirect = ['url' => $url];
            return $redirect;
        });
        $redirectFactory = $this->createStub(RedirectFactory::class);
        $redirectFactory->method('create')->willReturn($redirect);

        $messageManager = $this->createStub(MessageManager::class);
        $messageManager->method('addErrorMessage')->willReturnCallback(function ($message) use ($messageManager) {
            $this->errors[] = (string)$message;
            return $messageManager;
        });

        $context = $this->createStub(ActionContext::class);
        $context->method('getRequest')->willReturn($request);
        $context->method('getResultRedirectFactory')->willReturn($redirectFactory);
        $context->method('getMessageManager')->willReturn($messageManager);

        return $context;
    }

    private function logger(): LoggerInterface
    {
        $logger = $this->createStub(LoggerInterface::class);
        $logger->method('warning')->willReturnCallback(function ($message): void {
            $this->warnings[] = (string)$message;
        });
        $logger->method('critical')->willReturnCallback(static function ($e): void {
            throw new \LogicException('Unexpected critical log: ' . $e, 0, $e instanceof \Throwable ? $e : null);
        });

        return $logger;
    }

    /**
     * Provisioner over the in-memory table; identity lookups miss, so a new admin is created.
     */
    private function userProvisioner(): UserProvisioner
    {
        $empty = $this->createStub(User::class);
        $empty->method('getId')->willReturn(null);
        $collection = $this->createStub(Collection::class);
        $collection->method('addFieldToFilter')->willReturnSelf();
        $collection->method('setOrder')->willReturnSelf();
        $collection->method('setPageSize')->willReturnSelf();
        $collection->method('getFirstItem')->willReturn($empty);
        $collectionFactory = $this->createStub(UserCollectionFactory::class);
        $collectionFactory->method('create')->willReturn($collection);

        $userFactory = $this->createStub(UserFactory::class);
        $userFactory->method('create')->willReturnCallback(fn (): User => $this->newUser());

        return new UserProvisioner($userFactory, $this->userResource, $collectionFactory, new Random());
    }

    /**
     * Admin user model backed by a plain data array, on no ACL role yet.
     */
    private function newUser(): User
    {
        $data = [];
        $role = $this->createStub(Role::class);
        $role->method('getId')->willReturn(null);
        $user = $this->createStub(User::class);
        $user->method('getRole')->willReturn($role);
        $user->method('setData')->willReturnCallback(function ($key, $value = null) use (&$data, $user) {
            if (is_array($key)) {
                $data = $key;
            } else {
                $data[$key] = $value;
            }
            return $user;
        });
        $user->method('getData')->willReturnCallback(
            static function ($key = '') use (&$data) {
                return $key === '' ? $data : ($data[$key] ?? null);
            }
        );
        $user->method('getId')->willReturnCallback(static function () use (&$data) {
            return $data['user_id'] ?? null;
        });
        $user->method('getUserName')->willReturnCallback(static function () use (&$data) {
            return $data['username'] ?? null;
        });

        return $user;
    }

    /**
     * `admin_user` resource over {@see $rows}: save assigns ids, load and loadByUsername read rows back.
     */
    private function userTable(): UserResource
    {
        $resource = $this->createStub(UserResource::class);
        $resource->method('save')->willReturnCallback(function (User $user) use ($resource) {
            if ($user->getId() === null) {
                $user->setData('user_id', count($this->rows) + 1);
            }
            $this->rows[(int)$user->getId()] = $user->getData();
            return $resource;
        });
        $resource->method('load')->willReturnCallback(function (User $user, $id) use ($resource) {
            $user->setData($this->rows[(int)$id] ?? []);
            return $resource;
        });
        $resource->method('loadByUsername')->willReturnCallback(function (string $username) {
            foreach ($this->rows as $row) {
                if ($row['username'] === $username) {
                    return $row;
                }
            }
            return false;
        });
        $resource->method('recordLogin')->willReturnCallback(function () use ($resource) {
            $this->sessionLog[] = 'recordLogin';
            return $resource;
        });

        return $resource;
    }

    /**
     * RoleFactory whose roles exist as group roles.
     */
    private function roleFactory(): RoleFactory
    {
        $role = $this->createStub(Role::class);
        $role->method('load')->willReturnSelf();
        $role->method('getId')->willReturn(self::ADMIN_ROLE_ID);
        $role->method('getData')->willReturnCallback(static fn ($key) => $key === 'role_type' ? 'G' : null);
        $factory = $this->createStub(RoleFactory::class);
        $factory->method('create')->willReturn($role);

        return $factory;
    }

    /**
     * Admin auth session over {@see $sessionData}, logging {@see $sessionLog}.
     */
    private function authSession(): AuthSession
    {
        $session = $this->createStub(AuthSession::class);
        $session->method('__call')->willReturnCallback(function (string $method, array $args) use ($session) {
            if ($method === 'setUser') {
                $this->sessionLog[] = 'setUser:' . $args[0]->getData('username');
            } elseif ($method === 'setData') {
                $this->sessionData[$args[0]] = $args[1];
            }
            return $session;
        });
        $session->method('getData')->willReturnCallback(fn ($key = '') => $this->sessionData[$key] ?? null);
        $session->method('processLogin')->willReturnCallback(function () use ($session) {
            $this->sessionLog[] = 'processLogin';
            return $session;
        });

        return $session;
    }

    private function sessionCreator(Config $config): AdminSessionCreator
    {
        $authSession = $this->authSession();
        $tfaSession = $this->createStub(TfaSessionInterface::class);
        $tfaSession->method('grantAccess')->willReturnCallback(function (): void {
            $this->sessionLog[] = '2fa-granted';
        });
        $moduleManager = $this->createStub(ModuleManager::class);
        $moduleManager->method('isEnabled')->willReturn(true);
        $objectManager = $this->createStub(ObjectManagerInterface::class);
        $objectManager->method('get')->willReturn($tfaSession);
        $eventManager = $this->createStub(EventManager::class);
        $eventManager->method('dispatch')->willReturnCallback(function (string $event): void {
            $this->sessionLog[] = 'event:' . $event;
        });
        $tracker = $this->createStub(AdminSessionTracker::class);
        $tracker->method('processLogin')->willReturnCallback(function (): void {
            $this->sessionLog[] = 'tracker';
        });

        return new AdminSessionCreator(
            $authSession,
            $eventManager,
            $this->userResource,
            new SessionGranter($moduleManager, $objectManager, new IdpMfaPolicy($config)),
            $tracker,
            new IdpSessionStorage($authSession)
        );
    }

    /**
     * Replay guard with {@see \DmLab\SsoCore\Model\Saml\DbReplayGuard} semantics, without the table.
     */
    private function replayGuard(): SamlReplayGuardInterface
    {
        return new class implements SamlReplayGuardInterface {
            /** @var array<string,int> assertion hash → expires at */
            private array $used = [];

            public function assertFirstUse(string $issuer, string $assertionId, int $expiresAt): void
            {
                $now = time();
                $this->used = array_filter($this->used, static fn (int $expires): bool => $expires >= $now);
                $hash = hash('sha256', $issuer . "\n" . $assertionId);
                if (isset($this->used[$hash])) {
                    throw new SamlReplayException('SAML assertion ' . $assertionId . ' was already used.');
                }
                $this->used[$hash] = $expiresAt;
            }
        };
    }

    /**
     * In-memory browser cookie jar.
     */
    private function cookieJar(): CookieManagerInterface
    {
        return new class implements CookieManagerInterface {
            /** @var array<string,string> */
            public array $jar = [];
            /** @var CookieMetadata|null metadata of the last write or delete */
            public ?CookieMetadata $last = null;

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
            }
        };
    }
}
