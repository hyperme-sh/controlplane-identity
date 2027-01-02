# Service access tokens

[HM-044](https://github.com/hyperme-sh/docs/blob/main/planning/roadmap.md)
and the [client credentials design](https://github.com/FyberLabs/infra/issues/5692)
use dedicated Keycloak service accounts. No internal scopes belong on realm
defaults or interactive clients.

## Receiver

Reuse a `KeycloakJWTValidator`. Call `await validator.validate_service_token(token,
audience="verification", client_id="svc-aiuditor",
scopes=frozenset({"verification.status"}))` with the receiver's configured
policy. The synchronous equivalent is `validate_service_token_sync`.
This example illustrates the call shape. The reconciler owns actual grants.

Only RS256 realm access tokens with a single matching audience, a subject,
`typ=Bearer`, `account_type=service`, matching `azp` or `client_id` and every
required scope qualify. Both caller claims must agree when present. Configure
a service-only client with interactive flows disabled and the service account
mapper. Do not grant scopes to `controlplane-m2m`. The service path omits
interactive MFA and terms checks. Tenant, resource and account closure checks
remain with the route.

The HTTPS realm issuer must match exactly. The JWKS URL must be that issuer
plus `/protocol/openid-connect/certs`. PyJWT caches the set for five minutes.
A missing signing key on a warm cache triggers a bounded refresh. Clock skew
allowance is 30 seconds. Map `jwt.InvalidTokenError` to authentication denial.
A failed required key fetch raises `ServiceUnavailable` (HTTP 503).

## Caller

Create one `controlplane_identity.security.service_tokens.ServiceTokenClient`
per event loop and calling identity. Supply `issuer`, `jwks_url`, `client_id`,
the delivered `kid`, P-384 PEM bytes as `private_key`, and a dedicated
`httpx.AsyncClient` with default TLS verification and no user headers,
cookies or auth. The application owns the HTTP client's lifetime. Recreate
the service client when the reconciler delivers a rotated key.

Pass the target audience, a nonempty frozen set of scopes, a stable
`request_id`, absolute `asyncio.get_running_loop().time()` deadline and an async
`send(access_token, request_id)` callback to `request`. The callback sends a
replayable request to the configured service only, without redirects. Bind
the same request ID to the write on both attempts. Never log either token.
Use idempotent writes. A 401 triggers at most one refresh and retry. A 403
is returned unchanged. A 503 must leave queued work pending.

The client signs a separate 30-second ES384 assertion for each exchange.
Keycloak maps the requested scopes to a single audience. The returned
access token is verified before use. Concurrent requests share refreshes
per audience and scope set. Refresh starts on demand 31–40 seconds before
expiry and the request deadline includes token acquisition and retry.
A shared refresh runs for at most five seconds. Each waiter retains its own shorter or longer request deadline.

The worker calls `configured_client(client_id, key_setting)` inside its event
loop. Supply KEYCLOAK_ISSUER, KEYCLOAK_JWKS_URL, KEYCLOAK_CLIENT_KEY_ID and
either the named base64 PKCS#8 or private JWK setting or its _FILE path.
Restart workers on rotation to replace cached clients. Invalid settings
return 503 without key contents.

### Standalone service callers

Consumers that still require an earlier interactive Identity package can
install the `service-tokens` Git subdirectory and import
`controlplane_service_tokens`. The standalone wheel uses the same source
as `controlplane_identity.security.service_tokens` and installs no files
under the interactive package. CI compares both the direct wheel and the
wheel rebuilt from its source archive against that module.
