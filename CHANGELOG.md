# Changelog

## 0.3.0

- Added: **Generic OIDC** provider (`dmlab_admin_sso/generic/*`) — sign in through any OpenID Connect IdP (Keycloak, Authentik, Auth0, …) configured in admin, no plugin needed.
- Added: "Generic OIDC" in the Identity Provider list.
- Added: **SAML 2.0 admin login** (`dmlab_admin_sso/saml/*`) through any SAML IdP (AD FS, Entra ID, Okta, Keycloak), no plugin needed: generic preset `saml` ("Generic SAML 2.0" in the Identity Provider list), ACS `adminsso/saml/acs` and SP metadata `adminsso/saml/metadata` endpoints, encrypted assertions, optional signed AuthnRequests.
- Added: request state bound to the browser in an encrypted `Secure; SameSite=None` cookie; IdP-initiated login behind Allow IdP-Initiated Login (off by default).
- Added: `SamlPresetRegistry` for branded SAML provider plugins.
- Run `bin/magento setup:upgrade` for the sso-core SAML replay table.
- README: Keycloak and Authentik OIDC walkthroughs; SAML setup for Keycloak, Entra ID, Okta and AD FS.
- Fixed: README callback URL carries the trailing slash, as sent at runtime.
- Requires `ext-openssl` and `dmlab/module-sso-core ^0.3.0`.

## 0.2.4

- Requires Magento 2.4.7+ and PHP 8.2–8.5 (`^` constraints at the 2.4.7 module versions).
- CI: unit matrix PHP 8.2–8.5; CI installs no longer counted as Packagist downloads.
- composer.json: keywords, homepage, support links; suggests `dmlab/module-admin-scim`.
- README restructured with a configuration screenshot.

## 0.2.3

- Added: **Sign Out of IdP on Logout** (`dmlab_admin_sso/general/idp_logout`, default No). Admin logout of an SSO session redirects to the IdP `end_session_endpoint` with `id_token_hint`; register `https://<admin-host>/<admin-path>/admin/auth/login/` as a post-logout redirect URI at the IdP. Falls back to local logout when unavailable.
- Requires `dmlab/module-sso-core ^0.2.3`.

## 0.2.2

- **Admins are bound to IdP issuer + subject** (new `admin_user.dmlab_sso_issuer`, unique with the subject; run `setup:upgrade`). Existing links adopt the issuer of their next SSO login. A new IdP/issuer never takes over a linked admin by email: clear `dmlab_sso_subject_id` / `dmlab_sso_issuer` to re-link.
- **Magento 2FA is skipped only with IdP MFA evidence** (`amr` mfa/otp/hwk… or a trusted `acr`; new Trust IdP MFA / Trusted ACR Values, on by default). IdPs that send no `amr` (e.g. Google) or password-only logins now get the Magento 2FA prompt.
- **SSO-linked admins can no longer use password login while SSO is enabled**, even without Enforce SSO (includes local admins adopted by email). Break-glass allowlisted usernames are exempt; Allow Break-Glass Login is available without Enforce SSO.
- **Groups overage refuses the login** (groups sent as a distributed claim) instead of falling back to the default role.
- **Group to Role Map: the first matching line wins** (rule order, not IdP order); a repeated group keeps its first line. Only group-type (`G`) roles are assignable.
- SSO logins are registered with Magento_Security (Admin Account Sharing honoured); locked admins (`lock_expires`) are refused; pending sign-in states expire after 10 minutes (max 10 per session).
- RFC 9207 `iss` check on the callback; token endpoint auth per discovered methods. Requires `dmlab/module-sso-core ^0.2.2`.
- The backend Authentication `preference` is replaced by the plugin `Plugin\Backend\OpenSsoActions`, so it coexists with Magento_AdminAdobeIms. `App\Action\Plugin\Authentication` is removed; `CallbackHandler::handle()` returns `CallbackResult`.

## 0.2.1

- Fixed: HTTP 500 ("Password is required field") on every admin page after a new admin's first SSO login.
- Tested on Magento 2.4.9 and PHP 8.5.

## 0.2.0

- **Break-glass is off by default** and limited to an explicit username allowlist (`break_glass_usernames`). Installs relying on the old default (on) now have it off: set Allow Break-Glass Login = Yes and list usernames to keep a recovery path. Installs that saved it as on lose the bypass until usernames are listed.
- **`?break_glass=1` request param removed.**
- Enforce SSO now also blocks the REST admin-token endpoint (`POST /V1/integration/admin/token`).
- Email adoption of an existing admin requires an IdP-verified email; unverified → login refused.
- **No role resolves → SSO login refused, role never demoted** (previously `role_id` was reset to 0). A mapped or default role id that does not exist also refuses the login. No admin is created or linked on refusal.
- Requires `dmlab/module-sso-core ^0.2`; provider plugins must require `dmlab/module-admin-sso ^0.2`.
- Code: `RoleAssigner::assign()` takes a role id (call `resolve()` first); `EnforceSso` plugs `User::authenticate()` instead of `Auth::login()`; `EnforceSso::BREAK_GLASS_PARAM` removed.
- Client secret marked sensitive (kept out of `app:config:dump`).
- Provider labels are translatable.
- Honours optional preset capabilities: extra authorization params, discovery issuer policy; JWKS refetch on key rotation.
- Packaging: Magento module requirements declared, `Magento_TwoFactorAuth` suggested, OSL-3.0 headers, i18n phrases.

## 0.1.1

- Rebrand to the `dmlab` vendor and `DmLab` namespace.
