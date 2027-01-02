# controlplane-identity

Shared internal-token comparison, person/portal permissions, API-key validation,
Keycloak validation and purpose-bound session tokens. Public module contracts are
recorded in `contracts/identity.json`.

The package has no dependency on `api` or product implementations. An application
calls `controlplane_identity.configuration.configure_identity(settings)` before
using configured JWT or API-key operations. The settings object implements
`IdentitySettings`; existing secret rejection, audience/client allowlists and
host-setup purpose checks are preserved. Unconfigured operations fail rather than
using credential defaults. The `controlplane_api.config` (also aliased as `api.core.config`) performs this binding
for current services.

The `api.*` module aliases are maintained in `controlplane-core`. Identity
accepts only the current token namespaces for API-key, tenant and host setup
sessions. Services require users or hosts with archived Panopticon tokens to
obtain a current session.

## Base wallet proof verifier

Install `controlplane-identity` with the `wallet` extra to use this verifier.

`controlplane_identity.wallet.BaseWalletVerifier` verifies EIP-191 personal-sign
proofs against one operator-configured Base chain: 8453 or 84532. It checks the RPC
chain ID and pins contract reads and calls to one block. EOAs use signature
recovery; deployed wallets use ERC-1271. ERC-6492 wrappers are handled first and
forwarded unchanged to an operator-reviewed universal validator implementing
`isValidSig(address,bytes32,bytes)`. Configure its address and expected runtime
code hash through `CounterfactualValidator`; without that configuration wrappers
fail closed. The validator must implement deployment/preparation simulation for
both deployed and counterfactual wallets. This package does not deploy it.

Only read-only RPC methods are used, with bounded time, signature/message size
and contract-call gas. RPC URL and validator configuration belong to the server,
never the submitted proof. Validator acceptance tests use mocked RPC responses;
real validator and Base integration acceptance remain pending.

Services own challenge construction, SIWE parsing/domain/URI/time checks,
single-use nonce consumption, subject/purpose binding and verified-address session
or payout persistence. They must validate the signed challenge's chain against the
configured chain before calling the verifier. A successful signature is evidence
of wallet control, not a session or payout authorization.

An exact EIP-7702 delegation designator (`0xef0100` followed by a 20-byte
address) permits personal-sign recovery for the account's own key. If recovery
does not match, verification falls back to ERC-1271 on the account address, not
the delegate address. Other nonempty code always uses ERC-1271. ECDSA recovery
accepts only low-s signatures with wallet-standard v=27/28; contract proofs retain
their original bytes and contract-defined validation rules.

## Configured Entra account selector

`entra_binding.EntraAccountBinding.from_config` accepts exactly the `entra`
object from Infra's private startup configuration: tenant ID, object ID, issuer,
audience, subject and broker. `matches_verified_id_token(claims, broker=...)`
requires exact v2 ID-token claims for that binding. It never selects by email,
name or token roles. The configured public-cloud issuer must name the same
nonzero canonical tenant UUID. Configuration errors and object representations
omit binding values.

The service must first verify the ID token's signature, issuer, audience, time
and single-use nonce, and supply the broker from server configuration. This
helper is only an immutable account selector. It neither authenticates raw
claims nor creates an account, proves SEA ownership, authorizes a reconciler or
grants privileges. User Service owns transactional reconciliation; Auth owns
verified broker claims. Neither consumer is wired by this additive contract.

## Secret rotation

Settings may provide `usable_api_key_exchange_secrets()` and
`usable_api_keys_internal_tokens()`, ordered current then previous. Older
settings with only the singular methods remain supported. JWT minting and
outbound API-key validation use only the first value; they never promote a
previous value when the current slot is empty. API-key, tenant and host-setup
session decoders try configured secrets without changing issuer, expiry,
audience, purpose or account checks.

`internal_token_matches_any` compares every non-empty candidate without an early
successful return. `request_has_internal_token` accepts either its historical
single value or an explicit sequence. Consumers supply only the tokens for their
own trust boundary; unrelated internal credentials are never added implicitly.
Remove the previous values after the deployment overlap and token lifetime.
This code change preserves the package version; it does not publish a release.

## Original TEST run tokens

`nightly.configure_subjects` configures declared fixture subjects at owner startup.
`nightly.admitted_run` accepts only the binding returned after an owner's durable
admission. It is a context guard, not an admission service. The owner must await
native completion and retain unknown work. Derived tenant tokens preserve the
original `nightly_run` marker. Native Keycloak, tenant, host-setup and API-key
verifiers refuse bound tokens outside that context, including offline Gateway
verification. A managed legacy subject cannot substitute an unbound token.
Unrelated unbound credentials retain their existing checks.

The context is invalidated on exit, including inherited async tasks. New grants
cannot relabel old claims or change their native tenant. Consumers must install
the durable request adapter before accepting bound tokens. Missing adoption fails
closed; this module does not independently certify controller terminal release.

`nightly_http.Authority` implements the bounded raw-body owner-HMAC registry
transport for Python serving owners. `RunMiddleware` admits only a server-defined
method/path allowlist, surrounds the native transaction middleware, buffers the
bounded response and completes after native return. Errors retain pending work.
Its separately keyed control path accepts only register/status/seal/retire.
Configuration is restricted to canonical TEST API origins. Native handlers must
check the bound tenant/subject and pass the current-context guard to any worker
that may outlive a cancelled request. The adapter does not certify detached jobs.

## Service identity

[Service tokens](features/service-tokens.md) describes the dedicated receiver
policy and the Keycloak client credentials caller. No interactive client grants
or shared token settings change.
