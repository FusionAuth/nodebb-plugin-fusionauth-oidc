# NodeBB FusionAuth OpenID Connect

This FusionAuth-supported plugin authenticates NodeBB users through FusionAuth or another OpenID Connect provider using the Authorization Code grant.

## Compatibility

Plugin 3.x supports NodeBB `>=4.16.9 <5.0.0`. NodeBB 3 is not supported by this release because the implementation uses NodeBB 4's Promise-based user, group, database, settings, and authentication plugin APIs. This NodeBB 4 port is therefore a breaking major release.

The supported and tested target is:

- NodeBB 4.16.9
- Node.js 26.13.1
- MongoDB

## Routes and callback

The plugin registers these NodeBB routes:

- Login: `/auth/fusionauth-oidc`
- Callback: `/auth/fusionauth-oidc/callback`

Include NodeBB's configured base path when registering the callback with the identity provider. For example:

```text
https://nodebb.example/community/forum/auth/fusionauth-oidc/callback
```

NodeBB generates and verifies OAuth state for these routes. The plugin does not disable state/CSRF validation.

## Installation

1. Install and activate `nodebb-plugin-fusionauth-oidc` in the NodeBB admin panel.
2. Rebuild and restart NodeBB after installing or upgrading the plugin.
3. Open **Plugins > OpenID Connect**.
4. Enter the client and endpoint settings described below and save.

Saved settings reload the Passport strategy without requiring a NodeBB restart.

## Configuration

| Field | Required | Description |
| --- | --- | --- |
| Client Id | Yes | The OpenID Connect client identifier. |
| Client Secret | Yes | The client secret used for the authorization-code token exchange. |
| Discovery URL | No | Browser-accessible issuer base URL. The admin page appends `/.well-known/openid-configuration` and fills empty endpoint fields. |
| Authorization endpoint | Yes | Browser-accessible authorization endpoint. |
| Token endpoint | Yes | Token endpoint reachable from the NodeBB process or container. |
| Userinfo endpoint | Yes | Userinfo endpoint reachable from the NodeBB process or container. |
| Logout endpoint | No | Browser-accessible endpoint used after NodeBB logout. |
| Email claim | Yes | Name of the userinfo claim containing the user's email address. Defaults to `email`. |
| Roles claim | No | Name of a userinfo claim containing either one role string or an array of role strings. |

### Required userinfo claims

Every login requires:

- `sub`: a non-empty string that permanently identifies the identity-provider account.
- The configured email claim: a non-empty string.

`preferred_username` is optional. When it is absent or invalid, the plugin derives the NodeBB username from the validated email address.

If a roles claim is configured, its value may be a string or an array containing only strings. Malformed role values never grant administrator access.

## Account linking

Account resolution is deterministic:

1. An existing provider `sub` mapping always resolves to the same NodeBB user.
2. Otherwise, a matching NodeBB email address is linked to that existing user.
3. Otherwise, one new NodeBB user is created.
4. The provider subject mapping is persisted only after a NodeBB user has been resolved successfully.

Repeated and concurrent login attempts for the same subject or email are serialized to avoid duplicate users. Deleting a linked NodeBB user removes the reverse subject mapping; deleting a user without a mapping is safe.

## Administrator role synchronization

Leave **Roles claim** empty to leave NodeBB administrator membership unchanged.

When **Roles claim** is configured, each successful login synchronizes membership in NodeBB's `administrators` group:

- A valid role string equal to `admin`, or a valid role array containing `admin`, adds the user.
- A valid claim without `admin`, a missing claim, or a malformed claim removes an existing administrator membership.

Group changes are awaited. A failed group update fails the login instead of reporting a false success.

## Logout behavior

NodeBB performs its normal local logout first. If **Logout endpoint** is configured, the plugin then redirects the browser to that endpoint and appends the configured `client_id` query parameter. If it is not configured, NodeBB's normal post-logout behavior is unchanged.

## Local recovery login

If external login is unavailable or local login is hidden, open:

```text
https://nodebb.example/community/forum/login?local=1
```

Replace the origin and base path with the configured NodeBB URL. This exposes NodeBB's local login form for recovery.

## NodeBB 4 migration notes

Plugin 3.x:

- Uses `async`/`await` with NodeBB 4's Promise-based `User`, `Groups`, database, and `meta/settings` APIs.
- Returns NodeBB 4's authentication strategy descriptor with state checking enabled.
- Leaves session creation and `authenticationController.onSuccessfulLogin` to NodeBB core, preventing duplicate login/session handling.
- Validates OIDC subject, email, username, and roles claims before account or group changes.
- Treats userinfo network, response, status, and JSON failures as safe authentication errors without logging tokens or response bodies.

NodeBB 3 compatibility is intentionally not declared or claimed because this implementation is not tested against NodeBB 3's callback-era APIs.

## Local integration harness settings

For the sibling `nodebb-fusionauth-upgrade-test` full profile, configure the plugin manually with separate browser and container endpoints:

| Setting | Value |
| --- | --- |
| Client Id | `e9fdb985-9173-4e01-9d73-ac2d60d1dc8e` |
| Client Secret | `local-test-client-secret-not-for-production` |
| Discovery URL | Leave empty |
| Authorization endpoint | `https://fusionauth.localhost:8443/oauth2/authorize` |
| Token endpoint | `http://fusionauth:9011/oauth2/token` |
| Userinfo endpoint | `http://fusionauth:9011/oauth2/userinfo` |
| Logout endpoint | `https://fusionauth.localhost:8443/oauth2/logout` |
| Email claim | `email` |
| Roles claim | `roles` |

Register this exact callback in the local FusionAuth application:

```text
https://nodebb.localhost:8443/community/forum/auth/fusionauth-oidc/callback
```

The authorization and logout endpoints are opened by the browser, while the token and userinfo endpoints are called from the NodeBB container.

## Development

```bash
npm ci
npm test
npm run build
npm run lint
```

To link a development checkout into NodeBB:

1. Run `npm link` in this repository.
2. Run `npm link nodebb-plugin-fusionauth-oidc` in the NodeBB directory.
3. Rebuild and restart NodeBB.
