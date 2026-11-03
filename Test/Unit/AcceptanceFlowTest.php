<?php
/**
 * Copyright © DMLab. All rights reserved.
 * Licensed under the Open Software License version 3.0 (OSL-3.0). See LICENSE.
 */
declare(strict_types=1);

namespace DmLab\AdminSso\Test\Unit;

use DmLab\AdminSso\Block\Adminhtml\Login\Sso;
use DmLab\AdminSso\Controller\Adminhtml\Sso\Callback;
use DmLab\AdminSso\Model\ActiveProviderResolver;
use DmLab\AdminSso\Model\AdminSessionCreator;
use DmLab\AdminSso\Model\Config;
use DmLab\AdminSso\Model\Oidc\AuthorizationStarter;
use DmLab\AdminSso\Model\Oidc\CallbackHandler;
use DmLab\AdminSso\Model\Oidc\LogoutUrlResolver;
use DmLab\AdminSso\Model\PresetRegistry;
use DmLab\AdminSso\Model\RoleAssigner;
use DmLab\AdminSso\Model\Security\AdminSessionTracker;
use DmLab\AdminSso\Model\Session\IdpSessionStorage;
use DmLab\AdminSso\Model\TwoFactorAuth\IdpMfaPolicy;
use DmLab\AdminSso\Model\TwoFactorAuth\SessionGranter;
use DmLab\AdminSso\Model\UserProvisioner;
use DmLab\SsoCore\Api\AuthorizationStateStorageInterface;
use DmLab\SsoCore\Api\Data\AuthorizationStateInterface;
use DmLab\SsoCore\Api\ProviderPresetInterface;
use DmLab\SsoCore\Model\Data\Identity;
use DmLab\SsoCore\Model\Mapping\MappingEngine;
use DmLab\SsoCore\Model\Oidc\AuthorizationRequestFactory;
use DmLab\SsoCore\Model\Oidc\AuthorizationResponseValidator;
use DmLab\SsoCore\Model\Oidc\DiscoveryClient;
use DmLab\SsoCore\Model\Oidc\IdentityFactory;
use DmLab\SsoCore\Model\Oidc\IdTokenValidator;
use DmLab\SsoCore\Model\Oidc\LogoutUrlBuilder;
use DmLab\SsoCore\Model\Oidc\ProviderMetadata;
use DmLab\SsoCore\Model\Oidc\TokenClient;
use DmLab\SsoCore\Model\Oidc\TokenResponse;
use DmLab\SsoCore\Model\Oidc\UrlPolicy;
use DmLab\SsoCore\Model\Preset\GenericOidcConfig;
use DmLab\SsoCore\Model\Preset\GenericOidcConfigParser;
use DmLab\SsoCore\Model\Preset\GenericOidcPreset;
use Magento\Backend\App\Action\Context as ActionContext;
use Magento\Backend\Model\Auth\Session as AuthSession;
use Magento\Backend\Model\UrlInterface as BackendUrlInterface;
use Magento\Backend\Model\View\Result\Redirect;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\Controller\Result\RedirectFactory;
use Magento\Framework\Encryption\EncryptorInterface;
use Magento\Framework\Escaper;
use Magento\Framework\Event\ManagerInterface as EventManager;
use Magento\Framework\Math\Random;
use Magento\Framework\Message\ManagerInterface as MessageManager;
use Magento\Framework\Module\Manager as ModuleManager;
use Magento\Framework\ObjectManagerInterface;
use Magento\Framework\TestFramework\Unit\Helper\ObjectManager;
use Magento\Framework\View\Element\Template\Context;
use Magento\User\Model\ResourceModel\User as UserResource;
use Magento\User\Model\ResourceModel\User\Collection;
use Magento\User\Model\ResourceModel\User\CollectionFactory as UserCollectionFactory;
use Magento\User\Model\User;
use Magento\User\Model\UserFactory;
use Magento\Authorization\Model\Role;
use Magento\Authorization\Model\RoleFactory;
use Magento\TwoFactorAuth\Api\TfaSessionInterface;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;

/**
 * End-to-end acceptance test for the whole admin-SSO orchestration.
 *
 * Wires the real module objects — config, preset registry/resolver, login block,
 * start + callback handlers, JIT provisioner, role assigner, session creator — with
 * a concrete stub preset, driving the exact sequence the controllers run:
 * config → button → start (persist state) → callback (consume same state → identity)
 * → JIT provision → role assignment → session establishment.
 *
 * Only the true external boundaries are stubbed: the sso-core network clients
 * (discovery/token/JWKS/validator) and Magento persistence/session. Everything the
 * module owns is exercised for real, including the one-time state round-trip through
 * {@see AuthorizationStateStorage} shared between start and callback.
 */
class AcceptanceFlowTest extends TestCase
{
    private const CALLBACK_URL = 'https://magento.loc/admin/adminsso/sso/callback';
    private const CLIENT_ID = 'admin-sso-client';
    private const CLIENT_SECRET = 'topsecret';
    private const SUBJECT = 'idp-subject-1';
    private const EMAIL = 'jane.doe@example.com';
    private const GENERIC_PATH = 'dmlab_admin_sso/generic';
    private const KC_ISSUER = 'https://kc.example/realms/magento/';
    private const POST_LOGOUT_URL = 'https://magento.loc/admin/admin/auth/login/';

    /** @var array<string,mixed> config store backing the real Config/resolver */
    private array $configValues = [
        'dmlab_admin_sso/general/enabled' => '1',
        'dmlab_admin_sso/general/active_provider' => 'stub',
        'dmlab_admin_sso/general/client_id' => self::CLIENT_ID,
        'dmlab_admin_sso/general/client_secret' => 'enc:' . self::CLIENT_SECRET,
        'dmlab_admin_sso/general/group_role_map' => 'admins=5',
        'dmlab_admin_sso/general/default_role' => '1',
        'dmlab_admin_sso/general/trust_idp_mfa' => '1',
    ];

    public function testFullSsoLoginFlowFromConfigToSession(): void
    {
        $preset = $this->stubPreset();
        $config = $this->config();
        $registry = new PresetRegistry([$preset]);
        $resolver = new ActiveProviderResolver($this->scopeConfig(), $registry);

        // 1. Config + registry expose the active provider.
        self::assertSame($preset, $resolver->getActive());

        // 2. Login button is visible and branded from the active preset.
        $block = $this->loginBlock($config, $resolver);
        self::assertTrue($block->isAvailable());
        self::assertSame('Sign in with Stub', $block->getButtonLabel());

        // 3. Start: build the IdP URL and persist the one-time state.
        $stateStorage = $this->inMemoryStateStorage();
        $metadata = $this->metadata();
        $authUrl = $this->starter($config, $resolver, $stateStorage, $metadata)->start();

        $state = $this->stateFromUrl($authUrl);
        self::assertNotSame('', $state, 'start() must emit a state param in the auth URL');

        // 4. Callback: consume the SAME state (round-trip) and produce the identity.
        $callbackResult = $this->callbackHandler($config, $resolver, $stateStorage, $metadata)
            ->handle('auth-code', $state);
        $identity = $callbackResult->getIdentity();
        self::assertSame(self::SUBJECT, $identity->getSubjectId());
        self::assertSame(self::EMAIL, $identity->getEmail());
        self::assertSame(['admins'], $identity->getGroups());

        // 5. Role resolution before provisioning: "admins" maps to ACL role 5 (which exists).
        $userResource = $this->createMock(UserResource::class);
        $roleAssigner = new RoleAssigner($config, new MappingEngine(), $userResource, $this->roleFactory('5'));
        $roleId = $roleAssigner->resolve($identity);
        self::assertSame('5', $roleId);

        // 6. JIT provision (no local admin matches → a new one is created), then assign the role.
        $setDataCalls = [];
        $user = $this->newUser($setDataCalls);
        $provisioned = $this->provisioner($userResource, $user)->provision($identity);
        self::assertSame($user, $provisioned);
        $roleAssigner->assign($provisioned, $roleId);

        // 7. Session establishment: user logged in, 2FA satisfied by the IdP's `amr` MFA, login recorded.
        // setUser is a magic setter routed through SessionManager::__call.
        $authSession = $this->createMock(AuthSession::class);
        $authSession->expects(self::once())->method('__call')->with('setUser', [$provisioned]);
        $authSession->expects(self::once())->method('processLogin');
        $tfaSession = $this->createMock(TfaSessionInterface::class);
        $tfaSession->expects(self::once())->method('grantAccess');
        $moduleManager = $this->createStub(ModuleManager::class);
        $moduleManager->method('isEnabled')->willReturn(true);
        $objectManager = $this->createStub(ObjectManagerInterface::class);
        $objectManager->method('get')->willReturn($tfaSession);
        $granter = new SessionGranter($moduleManager, $objectManager, new IdpMfaPolicy($config));
        $eventManager = $this->createMock(EventManager::class);
        $eventManager->expects(self::once())
            ->method('dispatch')
            ->with('backend_auth_user_login_success', ['user' => $provisioned]);
        $userResource->expects(self::once())->method('recordLogin')->with($provisioned);

        $sessionTracker = $this->createMock(AdminSessionTracker::class);
        $sessionTracker->expects(self::once())->method('processLogin');

        // The raw ID token is kept for IdP logout (`id_token_hint`).
        $idpSession = $this->createMock(IdpSessionStorage::class);
        $idpSession->expects(self::once())->method('save')->with('the-id-token', 'stub');

        (new AdminSessionCreator($authSession, $eventManager, $userResource, $granter, $sessionTracker, $idpSession))
            ->create(
                $provisioned,
                $callbackResult->getClaims(),
                $callbackResult->getIdToken(),
                $callbackResult->getProviderCode()
            );

        // The new user carries the create payload, the IdP subject link, and role 5.
        $createPayload = $this->createPayload($setDataCalls);
        self::assertSame(self::EMAIL, $createPayload['email']);
        self::assertSame(self::SUBJECT, $createPayload[UserProvisioner::SUBJECT_FIELD]);
        self::assertSame('https://idp.example', $createPayload[UserProvisioner::ISSUER_FIELD]);
        self::assertContains(['role_id', 5], $setDataCalls, 'admins group must assign ACL role 5');
    }

    public function testUnmappedGroupsRefuseLoginWithoutProvisioning(): void
    {
        unset($this->configValues['dmlab_admin_sso/general/default_role']);
        $config = $this->config();
        $resolver = new ActiveProviderResolver($this->scopeConfig(), new PresetRegistry([$this->stubPreset()]));
        $stateStorage = $this->inMemoryStateStorage();
        $metadata = $this->metadata();
        $state = $this->stateFromUrl($this->starter($config, $resolver, $stateStorage, $metadata)->start());

        $userResource = $this->createMock(UserResource::class);
        $userResource->expects(self::never())->method('save');
        $provisioner = $this->createMock(UserProvisioner::class);
        $provisioner->expects(self::never())->method('provision');
        $sessionCreator = $this->createMock(AdminSessionCreator::class);
        $sessionCreator->expects(self::never())->method('create');

        $request = $this->createStub(RequestInterface::class);
        $request->method('getParam')->willReturnCallback(
            static fn(string $name) => ['code' => 'auth-code', 'state' => $state][$name] ?? null
        );
        $redirect = $this->createMock(Redirect::class);
        $redirect->expects(self::once())->method('setPath')->with('adminhtml/auth/login');
        $redirectFactory = $this->createStub(RedirectFactory::class);
        $redirectFactory->method('create')->willReturn($redirect);
        $messageManager = $this->createMock(MessageManager::class);
        $messageManager->expects(self::once())
            ->method('addErrorMessage')
            ->with('No admin role is mapped for your identity provider groups. Contact your administrator.');
        $context = $this->createStub(ActionContext::class);
        $context->method('getRequest')->willReturn($request);
        $context->method('getResultRedirectFactory')->willReturn($redirectFactory);
        $context->method('getMessageManager')->willReturn($messageManager);

        $controller = new Callback(
            $context,
            $this->callbackHandler($config, $resolver, $stateStorage, $metadata, ['engineering']),
            $provisioner,
            new RoleAssigner($config, new MappingEngine(), $userResource, $this->roleFactory('5')),
            $sessionCreator,
            $this->createStub(BackendUrlInterface::class),
            $this->createStub(Escaper::class),
            $this->createStub(LoggerInterface::class)
        );

        self::assertSame($redirect, $controller->execute());
    }

    public function testGenericPresetFlowFromConfigToRole(): void
    {
        $this->useGenericPreset([
            GenericOidcConfig::FIELD_ISSUER_URL => self::KC_ISSUER,
            GenericOidcConfig::FIELD_DISPLAY_NAME => 'Keycloak',
            GenericOidcConfig::FIELD_SCOPES => 'email groups',
            GenericOidcConfig::FIELD_GROUPS_CLAIM => 'roles',
            GenericOidcConfig::FIELD_EXTRA_AUTH_PARAMS => 'prompt=select_account',
        ]);
        $this->configValues['dmlab_admin_sso/general/group_role_map'] = 'magento-admins=5';
        $config = $this->config();
        $resolver = new ActiveProviderResolver($this->scopeConfig(), new PresetRegistry([$this->genericPreset()]));

        self::assertSame('Sign in with Keycloak', $this->loginBlock($config, $resolver)->getButtonLabel());

        $discovered = [];
        $record = static function (string $url, bool $issuerMatch) use (&$discovered): void {
            $discovered[] = [$url, $issuerMatch];
        };
        $stateStorage = $this->inMemoryStateStorage();
        $metadata = $this->genericMetadata();
        $authUrl = $this->starter($config, $resolver, $stateStorage, $metadata, $record)->start();

        $expectedDiscovery = [self::KC_ISSUER . '.well-known/openid-configuration', true];
        self::assertSame([$expectedDiscovery], $discovered);
        self::assertStringStartsWith(self::KC_ISSUER . 'protocol/openid-connect/auth?', $authUrl);
        $params = $this->queryParams($authUrl);
        self::assertSame('openid email groups', $params['scope']);
        self::assertSame('select_account', $params['prompt']);

        $identity = $this->callbackHandler(
            $config,
            $resolver,
            $stateStorage,
            $metadata,
            ['other'],
            $record,
            ['roles' => ['magento-admins']]
        )->handle('auth-code', $this->stateFromUrl($authUrl))->getIdentity();

        self::assertSame([$expectedDiscovery, $expectedDiscovery], $discovered);
        self::assertSame(['magento-admins'], $identity->getGroups());
        $roleAssigner = new RoleAssigner(
            $config,
            new MappingEngine(),
            $this->createStub(UserResource::class),
            $this->roleFactory('5')
        );
        self::assertSame('5', $roleAssigner->resolve($identity));
    }

    public function testGenericPresetWithEmptyGroupsClaimFallsBackToDefaultRole(): void
    {
        $this->useGenericPreset([
            GenericOidcConfig::FIELD_ISSUER_URL => self::KC_ISSUER,
            GenericOidcConfig::FIELD_GROUPS_CLAIM => '',
        ]);
        $this->configValues['dmlab_admin_sso/general/group_role_map'] = 'magento-admins=5';
        $config = $this->config();
        $resolver = new ActiveProviderResolver($this->scopeConfig(), new PresetRegistry([$this->genericPreset()]));
        $stateStorage = $this->inMemoryStateStorage();
        $metadata = $this->genericMetadata();
        $state = $this->stateFromUrl($this->starter($config, $resolver, $stateStorage, $metadata)->start());

        $identity = $this->callbackHandler($config, $resolver, $stateStorage, $metadata, ['magento-admins'])
            ->handle('auth-code', $state)
            ->getIdentity();

        self::assertSame([], $identity->getGroups());
        $roleAssigner = new RoleAssigner(
            $config,
            new MappingEngine(),
            $this->createStub(UserResource::class),
            $this->roleFactory('1')
        );
        self::assertSame('1', $roleAssigner->resolve($identity));
    }

    public function testGenericPresetWithBlankIssuerFailsStartAndLogsOutLocally(): void
    {
        $this->useGenericPreset([GenericOidcConfig::FIELD_ISSUER_URL => '']);
        $this->configValues[Config::XML_PATH_IDP_LOGOUT] = '1';
        $config = $this->config();
        $resolver = new ActiveProviderResolver($this->scopeConfig(), new PresetRegistry([$this->genericPreset()]));
        $discovered = [];
        $record = static function (string $url, bool $issuerMatch) use (&$discovered): void {
            $discovered[] = [$url, $issuerMatch];
        };

        $starter = $this->starter($config, $resolver, $this->inMemoryStateStorage(), $this->genericMetadata(), $record);
        try {
            $starter->start();
            self::fail('start() must reject a blank issuer.');
        } catch (\InvalidArgumentException $e) {
            self::assertSame('The OIDC issuer URL is not configured.', $e->getMessage());
        }

        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects(self::once())->method('warning')
            ->with(self::stringContains('The OIDC issuer URL is not configured.'));
        self::assertNull(
            $this->logoutResolver($config, $resolver, $this->genericMetadata(), $record, $logger)
                ->resolve('the-id-token', GenericOidcPreset::CODE)
        );
        self::assertSame([], $discovered);
    }

    public function testGenericPresetLogoutUsesEndSessionEndpoint(): void
    {
        $this->useGenericPreset([GenericOidcConfig::FIELD_ISSUER_URL => self::KC_ISSUER]);
        $this->configValues[Config::XML_PATH_IDP_LOGOUT] = '1';
        $config = $this->config();
        $resolver = new ActiveProviderResolver($this->scopeConfig(), new PresetRegistry([$this->genericPreset()]));
        $endSession = self::KC_ISSUER . 'protocol/openid-connect/logout';

        $url = $this->logoutResolver($config, $resolver, $this->genericMetadata($endSession))
            ->resolve('the-id-token', GenericOidcPreset::CODE);

        self::assertNotNull($url);
        self::assertStringStartsWith($endSession . '?', $url);
        self::assertSame(
            [
                'id_token_hint' => 'the-id-token',
                'client_id' => self::CLIENT_ID,
                'post_logout_redirect_uri' => self::POST_LOGOUT_URL,
            ],
            $this->queryParams($url)
        );
    }

    /**
     * The array payload passed to setData when creating the user.
     *
     * @param array<int,array{0:mixed,1:mixed}> $setDataCalls captured [$key,$value] pairs
     * @return array<string,mixed>
     */
    private function createPayload(array $setDataCalls): array
    {
        foreach ($setDataCalls as [$key]) {
            if (is_array($key) && array_key_exists('username', $key)) {
                return $key;
            }
        }

        self::fail('No user-create payload was captured.');
    }

    /**
     * Concrete stub provider preset — a plugin would register one like it.
     */
    private function stubPreset(): ProviderPresetInterface
    {
        return new class implements ProviderPresetInterface {
            public function getCode(): string
            {
                return 'stub';
            }

            public function getLabel(): string
            {
                return 'Stub IdP';
            }

            public function buildDiscoveryUrl(array $config): string
            {
                return 'https://idp.example/.well-known/openid-configuration';
            }

            public function getDefaultScopes(): array
            {
                return ['openid', 'email', 'groups'];
            }

            public function getGroupsClaim(): ?string
            {
                return 'groups';
            }

            public function getButtonLabel(): string
            {
                return 'Sign in with Stub';
            }

            public function getButtonIconUrl(): ?string
            {
                return null;
            }
        };
    }

    /**
     * Real Config over the array-backed scope config + a pass-through encryptor.
     */
    private function config(): Config
    {
        $encryptor = $this->createStub(EncryptorInterface::class);
        $encryptor->method('decrypt')->willReturnCallback(
            static fn(string $value): string => str_starts_with($value, 'enc:') ? substr($value, 4) : $value
        );

        return new Config($this->scopeConfig(), $encryptor);
    }

    /**
     * Array-backed ScopeConfigInterface shared by Config and the resolver.
     *
     * @return ScopeConfigInterface&\PHPUnit\Framework\MockObject\Stub
     */
    private function scopeConfig(): ScopeConfigInterface
    {
        $scopeConfig = $this->createStub(ScopeConfigInterface::class);
        $scopeConfig->method('getValue')
            ->willReturnCallback(fn(string $path) => $this->configValues[$path] ?? null);
        $scopeConfig->method('isSetFlag')
            ->willReturnCallback(fn(string $path): bool => (bool)($this->configValues[$path] ?? false));

        return $scopeConfig;
    }

    /**
     * Make the generic preset active with the given `dmlab_admin_sso/generic/*` values.
     *
     * @param array<string,string> $fields GenericOidcConfig::FIELD_* => stored value
     */
    private function useGenericPreset(array $fields): void
    {
        $this->configValues['dmlab_admin_sso/general/active_provider'] = GenericOidcPreset::CODE;
        foreach ($fields as $field => $value) {
            $this->configValues[self::GENERIC_PATH . '/' . $field] = $value;
        }
    }

    /**
     * The real sso-core generic preset as etc/di.xml wires it, over the array-backed scope config.
     */
    private function genericPreset(): GenericOidcPreset
    {
        return new GenericOidcPreset(
            new GenericOidcConfig($this->scopeConfig(), self::GENERIC_PATH),
            new GenericOidcConfigParser(new UrlPolicy())
        );
    }

    private function genericMetadata(?string $endSessionEndpoint = null): ProviderMetadata
    {
        return new ProviderMetadata(
            rtrim(self::KC_ISSUER, '/'),
            self::KC_ISSUER . 'protocol/openid-connect/auth',
            self::KC_ISSUER . 'protocol/openid-connect/token',
            self::KC_ISSUER . 'protocol/openid-connect/certs',
            [],
            [],
            false,
            $endSessionEndpoint
        );
    }

    /**
     * DiscoveryClient stub returning $metadata; $onDiscover receives (discoveryUrl, requireIssuerMatch).
     */
    private function discoveryClient(ProviderMetadata $metadata, ?callable $onDiscover): DiscoveryClient
    {
        $discovery = $this->createStub(DiscoveryClient::class);
        $discovery->method('discover')->willReturnCallback(
            static function (string $url, bool $issuerMatch = true) use ($metadata, $onDiscover): ProviderMetadata {
                if ($onDiscover !== null) {
                    $onDiscover($url, $issuerMatch);
                }

                return $metadata;
            }
        );

        return $discovery;
    }

    private function logoutResolver(
        Config $config,
        ActiveProviderResolver $resolver,
        ProviderMetadata $metadata,
        ?callable $onDiscover = null,
        ?LoggerInterface $logger = null
    ): LogoutUrlResolver {
        $backendUrl = $this->createStub(BackendUrlInterface::class);
        $backendUrl->method('getUrl')->willReturn(self::POST_LOGOUT_URL);

        return new LogoutUrlResolver(
            $config,
            $resolver,
            $this->discoveryClient($metadata, $onDiscover),
            new LogoutUrlBuilder(),
            $backendUrl,
            $logger ?? $this->createStub(LoggerInterface::class)
        );
    }

    /**
     * In-memory one-time state storage shared by start and callback, so the state
     * start persists is the one callback consumes (replay-protected: consumed once).
     * The session-backed production storage has its own unit test.
     */
    private function inMemoryStateStorage(): AuthorizationStateStorageInterface
    {
        return new class implements AuthorizationStateStorageInterface {
            /** @var array<string,AuthorizationStateInterface> */
            private array $states = [];

            public function save(AuthorizationStateInterface $state): void
            {
                $this->states[$state->getState()] = $state;
            }

            public function consume(string $state): ?AuthorizationStateInterface
            {
                $entry = $this->states[$state] ?? null;
                unset($this->states[$state]);

                return $entry;
            }
        };
    }

    private function loginBlock(Config $config, ActiveProviderResolver $resolver): Sso
    {
        return (new ObjectManager($this))->getObject(Sso::class, [
            'context' => $this->createStub(Context::class),
            'config' => $config,
            'activeProviderResolver' => $resolver,
            'backendUrl' => $this->createStub(BackendUrlInterface::class),
        ]);
    }

    private function metadata(): ProviderMetadata
    {
        return new ProviderMetadata(
            'https://idp.example',
            'https://idp.example/authorize',
            'https://idp.example/token',
            'https://idp.example/jwks'
        );
    }

    private function starter(
        Config $config,
        ActiveProviderResolver $resolver,
        AuthorizationStateStorageInterface $stateStorage,
        ProviderMetadata $metadata,
        ?callable $onDiscover = null
    ): AuthorizationStarter {
        $discovery = $this->discoveryClient($metadata, $onDiscover);

        $backendUrl = $this->createStub(BackendUrlInterface::class);
        $backendUrl->method('getUrl')->willReturn(self::CALLBACK_URL);

        return new AuthorizationStarter(
            $config,
            $resolver,
            $discovery,
            new AuthorizationRequestFactory(new Random()),
            $stateStorage,
            $backendUrl
        );
    }

    private function callbackHandler(
        Config $config,
        ActiveProviderResolver $resolver,
        AuthorizationStateStorageInterface $stateStorage,
        ProviderMetadata $metadata,
        array $groups = ['admins'],
        ?callable $onDiscover = null,
        array $extraClaims = []
    ): CallbackHandler {
        $discovery = $this->discoveryClient($metadata, $onDiscover);

        $tokenClient = $this->createStub(TokenClient::class);
        $tokenClient->method('exchangeCode')->willReturn(new TokenResponse('the-id-token'));

        $validator = $this->createStub(IdTokenValidator::class);
        $validator->method('validateForProvider')->willReturn([
            'sub' => self::SUBJECT,
            'iss' => 'https://idp.example',
            'email' => self::EMAIL,
            'name' => 'Jane Doe',
            'groups' => $groups,
            'amr' => ['pwd', 'mfa'],
        ] + $extraClaims);

        $backendUrl = $this->createStub(BackendUrlInterface::class);
        $backendUrl->method('getUrl')->willReturn(self::CALLBACK_URL);

        return new CallbackHandler(
            $config,
            $resolver,
            $discovery,
            $tokenClient,
            $validator,
            new IdentityFactory(),
            $stateStorage,
            $backendUrl,
            new AuthorizationResponseValidator()
        );
    }

    /**
     * Provisioner whose lookups miss (no existing admin), so a new user is created.
     *
     * @param UserResource&\PHPUnit\Framework\MockObject\MockObject $userResource
     * @param User&\PHPUnit\Framework\MockObject\MockObject $newUser
     */
    private function provisioner(UserResource $userResource, User $newUser): UserProvisioner
    {
        $emptyUser = $this->createStub(User::class);
        $emptyUser->method('getId')->willReturn(null);

        $collection = $this->createStub(Collection::class);
        $collection->method('addFieldToFilter')->willReturnSelf();
        $collection->method('setPageSize')->willReturnSelf();
        $collection->method('getFirstItem')->willReturn($emptyUser);

        $collectionFactory = $this->createStub(UserCollectionFactory::class);
        $collectionFactory->method('create')->willReturn($collection);

        $userFactory = $this->createStub(UserFactory::class);
        $userFactory->method('create')->willReturn($newUser);

        $random = $this->createStub(Random::class);
        $random->method('getRandomString')->willReturn('RANDOMPASSWORD');

        return new UserProvisioner($userFactory, $userResource, $collectionFactory, $random);
    }

    /**
     * New admin user mock that records every setData call and reports no current role.
     *
     * @param array<int,mixed> $setDataCalls captured setData arguments, by reference
     * @return User&\PHPUnit\Framework\MockObject\Stub
     */
    /**
     * RoleFactory stub whose created role loads with the given id (i.e. the role
     * exists). RoleAssigner probes this before assigning.
     */
    private function roleFactory(string $roleId): RoleFactory
    {
        $role = $this->createStub(Role::class);
        $role->method('load')->willReturnSelf();
        $role->method('getId')->willReturn($roleId);
        $role->method('getData')->willReturnCallback(static fn ($key) => $key === 'role_type' ? 'G' : null);

        $factory = $this->createStub(RoleFactory::class);
        $factory->method('create')->willReturn($role);

        return $factory;
    }

    private function newUser(array &$setDataCalls): User
    {
        $role = $this->createStub(Role::class);
        $role->method('getId')->willReturn(null);

        $user = $this->createStub(User::class);
        $user->method('getRole')->willReturn($role);
        // DataObject::setData is ($key, $value = null); the mock always passes both,
        // so each captured call is [$key, $value] — $key is the array on a bulk set.
        $user->method('setData')->willReturnCallback(
            function ($key, $value = null) use (&$setDataCalls, $user) {
                $setDataCalls[] = [$key, $value];
                return $user;
            }
        );

        return $user;
    }

    /**
     * Extract the `state` query param from an authorization URL.
     */
    private function stateFromUrl(string $url): string
    {
        return (string)($this->queryParams($url)['state'] ?? '');
    }

    /**
     * @return array<string,mixed>
     */
    private function queryParams(string $url): array
    {
        parse_str((string)parse_url($url, PHP_URL_QUERY), $params);

        return $params;
    }
}
