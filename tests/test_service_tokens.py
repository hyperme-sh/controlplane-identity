"""Isolated service identity contracts for source and installed distributions."""

import asyncio
import base64
import time
from unittest.mock import Mock
from urllib.parse import parse_qs

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from controlplane_identity.security.keycloak_jwt import KeycloakJWTValidator
from controlplane_identity.security.service_tokens import ServiceTokenClient, ServiceUnavailable

ISSUER = "https://identity.invalid/realms/controlplane"
CERTS = ISSUER + "/protocol/openid-connect/certs"
CLIENT = "svc-aiuditor"
TARGET = dict(audience="verification", scopes=frozenset({"verification.status"}))
POLICY = dict(**TARGET, client_id=CLIENT)


@pytest.fixture(scope="module")
def signer():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def jwks(key, kid="first"):
    public = jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key(), as_dict=True)
    return {"keys": [dict(public, kid=kid, use="sig", alg="RS256")]}


def token(key, kid="first", **changes):
    now = int(time.time())
    claims = dict(iss=ISSUER, sub="service-account", azp=CLIENT, typ="Bearer", account_type="service",
                  scope="verification.status", aud="verification", iat=now, exp=now + 300)
    claims.update(changes)
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": kid})


@pytest.fixture
def validator(monkeypatch, signer):
    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", Mock(return_value=jwks(signer)))
    return KeycloakJWTValidator(CERTS, ISSUER, "unrelated-interactive-client")


async def test_isolated_service_validation(validator, signer):
    claims = await validator.validate_service_token(token(signer), **POLICY)
    assert claims["azp"] == CLIENT
    assert validator.validate_service_token_sync(
        token(signer, aud=["verification"], client_id=CLIENT, nbf=int(time.time())+10), **POLICY
    )["account_type"] == "service"


@pytest.mark.parametrize("changes", [
    {"iss": ISSUER + "-other"}, {"aud": "plane"}, {"aud": ["verification", "plane"]},
    {"typ": "ID"}, {"account_type": "human"}, {"account_type": None}, {"azp": "svc-other"},
    {"client_id": "controlplane-m2m"}, {"azp": "controlplane-m2m"}, {"scope": "verification.status.write"},
    {"scope": ["verification.status"]}, {"exp": 1}, {"exp": None}, {"sub": ""},
    {"nbf": 4000000000}, {"exp": "4000000000"},
])
def test_reject_wrong_service_claims(validator, signer, changes):
    with pytest.raises(jwt.InvalidTokenError):
        validator.validate_service_token_sync(token(signer, **changes), **POLICY)


def test_jwks_rotation_and_retirement(validator, signer):
    fetch = jwt.PyJWKClient.fetch_data
    validate = validator.validate_service_token_sync
    first = token(signer)
    validate(first, **POLICY)
    replacement = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    fetch.return_value = jwks(replacement, "next")
    validate(token(replacement, "next"), **POLICY)
    for bad in (first, token(signer, "next"), token(signer, "unknown")):
        with pytest.raises(jwt.InvalidTokenError):
            validate(bad, **POLICY)
    assert fetch.call_count == 2


def test_jwks_outage_is_bounded(validator, signer):
    fetch = jwt.PyJWKClient.fetch_data
    fetch.side_effect = jwt.PyJWKClientConnectionError("not available")
    for _ in range(2):
        with pytest.raises(ServiceUnavailable) as failure:
            validator.validate_service_token_sync(token(signer), **POLICY)
        assert failure.value.status_code == 503
    assert fetch.call_count == 1


def client_options(key):
    return dict(issuer=ISSUER, jwks_url=CERTS, client_id=CLIENT, kid="test-key",
                private_key=key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()))


@pytest.mark.parametrize(("setting", "value", "message"), [
    ("issuer", "", "KEYCLOAK_ISSUER"), ("jwks_url", "", "KEYCLOAK_JWKS_URL"),
    ("jwks_url", "https://other.invalid/certs", "KEYCLOAK_JWKS_URL"),
    ("client_id", "controlplane-m2m", "KEYCLOAK_CLIENT_ID"),
    ("private_key", b"", "KEYCLOAK_CLIENT_PRIVATE_KEY"), ("kid", "", "KEYCLOAK_CLIENT_KEY_ID"),
])
def test_invalid_settings(setting, value, message):
    options = client_options(ec.generate_private_key(ec.SECP384R1()))
    options[setting] = value
    with pytest.raises(ValueError, match=message):
        ServiceTokenClient(**options, http=Mock())


def call(client, send, **changes):
    options = dict(TARGET, send=send, deadline=asyncio.get_running_loop().time()+5, request_id="write-id")
    return client.request(**(options | changes))


async def test_coalesced_refresh_and_one_retry(validator, signer):
    key = ec.generate_private_key(ec.SECP384R1())
    assertions = set()
    sent = []

    async def exchange(request):
        assert str(request.url) == ISSUER + "/protocol/openid-connect/token"
        form = parse_qs(request.content.decode())
        assert form["grant_type"] == ["client_credentials"]
        assert "client_secret" not in form
        assertion, = form["client_assertion"]
        assert jwt.get_unverified_header(assertion)["kid"] == "test-key"
        assert len(base64.urlsafe_b64decode(assertion.split(".")[-1])) == 96
        payload = jwt.decode(assertion, key.public_key(), algorithms=["ES384"], audience=ISSUER, issuer=CLIENT)
        assert payload["sub"] == CLIENT and payload["exp"] - payload["iat"] == 30
        assert payload["jti"] not in assertions
        assertions.add(payload["jti"])
        await asyncio.sleep(0)
        value = token(signer, jti=payload["jti"], scope=form["scope"][0])
        return httpx.Response(200, json=dict(access_token=value, token_type="Bearer", expires_in=300))

    async def send(value, request_id):
        sent.append((value, request_id))
        return httpx.Response(401 if value == sent[0][0] else 200)

    async with httpx.AsyncClient(transport=httpx.MockTransport(exchange)) as http:
        client = ServiceTokenClient(http=http, **client_options(key))
        results = await asyncio.gather(*(call(client, send) for _ in range(10)))
        assert all(r.status_code == 200 for r in results)
        assert len(assertions) == 2
        assert {item[1] for item in sent} == {"write-id"}
        assert len({item[0] for item in sent}) == 2

        async def forbidden(value, request_id):
            return httpx.Response(403)

        assert (await call(client, forbidden)).status_code == 403
        assert len(assertions) == 2
        await call(client, forbidden, scopes=frozenset({"another.scope"}))
        assert len(assertions) == 3
        with pytest.raises(ServiceUnavailable):
            await call(client, forbidden, audience="plane")
        assert len(assertions) == 4
        with pytest.raises(ValueError, match="KEYCLOAK_AUDIENCE"):
            await call(client, forbidden, audience="")

        async def denied(value, request_id):
            return httpx.Response(401)

        assert (await call(client, denied)).status_code == 401
        assert len(assertions) == 5


async def test_token_endpoint_failure_and_deadline():
    async def exchange(request):
        return httpx.Response(503)

    async with httpx.AsyncClient(transport=httpx.MockTransport(exchange)) as http:
        client = ServiceTokenClient(http=http, **client_options(ec.generate_private_key(ec.SECP384R1())))
        sender = Mock()
        with pytest.raises(ServiceUnavailable):
            await call(client, sender)
        with pytest.raises(ServiceUnavailable):
            await call(client, sender, deadline=asyncio.get_running_loop().time()-1)
        sender.assert_not_called()


async def test_waiters_have_independent_deadlines(validator, signer):
    started = asyncio.Event()
    release = asyncio.Event()
    exchanges = []

    async def exchange(request):
        exchanges.append(request)
        started.set()
        await release.wait()
        return httpx.Response(200, json=dict(access_token=token(signer), token_type="Bearer", expires_in=300))

    async def send(value, request_id):
        return httpx.Response(200)

    async with httpx.AsyncClient(transport=httpx.MockTransport(exchange)) as http:
        client = ServiceTokenClient(http=http, **client_options(ec.generate_private_key(ec.SECP384R1())))
        deadline = asyncio.get_running_loop().time() + 0.2
        short = asyncio.create_task(call(client, send, deadline=deadline))
        await asyncio.wait_for(started.wait(), 2)
        long = asyncio.create_task(call(client, send))
        with pytest.raises(ServiceUnavailable):
            await short
        release.set()
        assert (await long).status_code == 200
        assert len(exchanges) == 1


@pytest.mark.parametrize("jwk", [True, False])
async def test_configured_service_client(monkeypatch, jwk, tmp_path):
    from controlplane_identity.security.service_tokens import configured_client
    from fastapi import HTTPException

    key = ec.generate_private_key(ec.SECP384R1())
    value = jwt.algorithms.ECAlgorithm.to_jwk(key) if jwk else base64.b64encode(key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())).decode()
    monkeypatch.setenv("KEYCLOAK_ISSUER", ISSUER)
    monkeypatch.setenv("KEYCLOAK_JWKS_URL", CERTS)
    monkeypatch.setenv("KEYCLOAK_CLIENT_KEY_ID", "service-1")
    setting = "TEST_CALLER_KEY"
    monkeypatch.setenv(setting, "invalid")
    with pytest.raises(HTTPException) as exc:
        configured_client(CLIENT, setting)
    assert exc.value.status_code == 503 and setting in exc.value.detail
    if jwk:
        monkeypatch.setenv(setting, value)
    else:
        path = tmp_path / "service"
        path.write_text(value)
        monkeypatch.delenv(setting)
        monkeypatch.setenv(setting + "_FILE", str(path))
    client = configured_client(CLIENT, setting)
    assert configured_client(CLIENT, setting) is client
    assert client._key.public_key().public_numbers() == key.public_key().public_numbers()
