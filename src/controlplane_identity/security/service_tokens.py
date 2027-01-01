"""Keycloak client credentials. No interactive identity or shared-token fallback."""

from __future__ import annotations

import asyncio
import re
import secrets
import threading
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from fastapi import HTTPException


class ServiceUnavailable(HTTPException):
    """The operation was not authorized for delivery. Retain queued work."""

    def __init__(self) -> None:
        super().__init__(503, "Keycloak service authentication unavailable")


def _setting(name: str, value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]*", value):
        raise ValueError(f"Missing or invalid {name}")
    return value


def _issuer(value: str) -> str:
    try:
        url = urlsplit(value)
        if (url.scheme == "https" and url.hostname and url.username is None
                and url.port != 0 and url.netloc == url.netloc.strip()
                and re.fullmatch(r"/realms/[A-Za-z0-9_-][A-Za-z0-9_.-]*", url.path)
                and value == f"https://{url.netloc}{url.path}"
                and not re.search(r"[\\\s\x00-\x1f]", value)):
            return value
    except (TypeError, ValueError):
        raise ValueError("Missing or invalid KEYCLOAK_ISSUER") from None
    raise ValueError("Missing or invalid KEYCLOAK_ISSUER")


def _service_id(value: str) -> str:
    if not _setting("KEYCLOAK_CLIENT_ID", value).startswith("svc-") or value == "svc-":
        raise ValueError("Invalid KEYCLOAK_CLIENT_ID: expected a dedicated svc- client")
    return value


def _target(audience: str, scopes: frozenset[str]) -> None:
    _setting("KEYCLOAK_AUDIENCE", audience)
    if not isinstance(scopes, frozenset) or not scopes:
        raise ValueError("Missing KEYCLOAK_SCOPE")
    for scope in scopes:
        _setting("KEYCLOAK_SCOPE", scope)


class ServiceKeys:
    """One verifier per configured issuer. Cache sets, never individual keys."""

    def __init__(self, issuer: str, jwks_url: str) -> None:
        self.issuer = _issuer(issuer)
        if jwks_url != issuer + "/protocol/openid-connect/certs":
            raise ValueError("KEYCLOAK_JWKS_URL must match KEYCLOAK_ISSUER")
        self.client = jwt.PyJWKClient(jwks_url, lifespan=300, timeout=2)
        self._lock = threading.Lock()
        self._retry_at = 0.0
        self._miss_at = 0.0

    def _keys(self, refresh: bool):
        try:
            return self.client.get_signing_keys(refresh=refresh)
        except (jwt.PyJWTError, OSError, ValueError, TypeError, KeyError):
            self._retry_at = time.monotonic() + 2
            raise ServiceUnavailable() from None

    def _key(self, kid: str):
        with self._lock:
            now = time.monotonic()
            cache = self.client.jwk_set_cache
            cold = cache is None or cache.get() is None
            if cold and now < self._retry_at:
                raise ServiceUnavailable()
            keys = self._keys(False)
            key = self.client.match_kid(keys, kid)
            if key is None and not cold:
                if now < self._retry_at:
                    raise ServiceUnavailable()
                if now >= self._miss_at:
                    key = self.client.match_kid(self._keys(True), kid)
                    self._miss_at = time.monotonic() + 5
            if key is None or key.algorithm_name != "RS256":
                raise jwt.InvalidTokenError("Unknown service signing key")
            return key.key

    def validate(self, token: str, *, audience: str, client_id: str,
                 scopes: frozenset[str]) -> dict[str, object]:
        _target(audience, scopes)
        _service_id(client_id)
        header = jwt.get_unverified_header(token)
        kid = header.get("kid")
        if header.get("alg") != "RS256" or not isinstance(kid, str) or not kid.strip():
            raise jwt.InvalidTokenError("Expected RS256 and a signing key ID")
        try:
            claims = jwt.decode(
                token, self._key(kid), algorithms=["RS256"], issuer=self.issuer,
                audience=audience, leeway=30,
                options={"require": ["iss", "aud", "exp", "sub", "typ", "scope", "account_type"]},
            )
        except (TypeError, OverflowError, ValueError):
            raise jwt.InvalidTokenError("Invalid service token") from None
        _check_claims(claims, audience, client_id, scopes)
        return claims


def _check_claims(claims, audience, client_id, scopes):
    if claims["aud"] not in (audience, [audience]):
        raise jwt.InvalidTokenError("Expected a single service audience")
    if claims["typ"] != "Bearer" or claims["account_type"] != "service" or not claims["sub"].strip():
        raise jwt.InvalidTokenError("Service access token required")
    callers = [claims[key] for key in ("azp", "client_id") if key in claims]
    if not callers or any(value != client_id for value in callers):
        raise jwt.InvalidTokenError("Unexpected calling service")
    if not isinstance(claims["scope"], str) or not scopes.issubset(claims["scope"].split()):
        raise jwt.InvalidTokenError("Missing service scope")
    for date in ("exp", "iat", "nbf"):
        if date in claims and type(claims[date]) is not int:
            raise jwt.InvalidTokenError("Invalid service timestamp")


@dataclass(frozen=True)
class _Token:
    value: str = field(repr=False)
    refresh_at: float


class ServiceTokenClient:
    """Own one instance per caller and event loop. The caller owns the HTTP client."""

    def __init__(self, *, issuer: str, jwks_url: str, client_id: str, kid: str,
                 private_key: bytes, http: httpx.AsyncClient) -> None:
        self._keys = ServiceKeys(issuer, jwks_url)
        self._client_id = _service_id(client_id)
        self._kid = _setting("KEYCLOAK_CLIENT_KEY_ID", kid)
        try:
            key = load_pem_private_key(private_key, password=None)
        except (TypeError, ValueError):
            raise ValueError("Missing or invalid KEYCLOAK_CLIENT_PRIVATE_KEY") from None
        if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP384R1):
            raise ValueError("KEYCLOAK_CLIENT_PRIVATE_KEY must use P-384")
        self._key = key
        self._http = http
        self._tokens: dict[tuple[str, frozenset[str]], _Token] = {}
        self._pending: dict[tuple[str, frozenset[str]], asyncio.Task[_Token]] = {}

    def _assertion(self) -> str:
        now = int(time.time())
        return jwt.encode(
            {"iss": self._client_id, "sub": self._client_id, "aud": self._keys.issuer,
             "iat": now, "exp": now + 30, "jti": secrets.token_urlsafe(24)},
            self._key, algorithm="ES384", headers={"kid": self._kid},
        )

    async def _exchange(self, target) -> _Token:
        audience, scopes = target
        started = time.monotonic()
        try:
            async with asyncio.timeout(5):
                response = await self._http.post(
                    self._keys.issuer + "/protocol/openid-connect/token",
                    follow_redirects=False, auth=None,
                    data={
                        "grant_type": "client_credentials", "client_id": self._client_id,
                        "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                        "client_assertion": self._assertion(), "scope": " ".join(sorted(scopes)),
                    },
                )
                response.raise_for_status()
                data = response.json()
                if not isinstance(data, dict) or data.get("token_type", "").lower() != "bearer":
                    raise ServiceUnavailable()
                value = data["access_token"]
                claims = await asyncio.to_thread(
                    self._keys.validate, value, audience=audience, client_id=self._client_id, scopes=scopes
                )
                lifetime = data["expires_in"]
                if type(lifetime) is not int:
                    raise ServiceUnavailable()
                expires = min(started + lifetime, time.monotonic() + claims["exp"] - time.time())
                refresh_at = expires - 31 - secrets.randbelow(10)
                if refresh_at <= time.monotonic():
                    raise ServiceUnavailable()
                result = _Token(value, refresh_at)
                self._tokens[target] = result
                return result
        except (httpx.HTTPError, jwt.PyJWTError, TimeoutError, ValueError, KeyError, TypeError, AttributeError):
            raise ServiceUnavailable() from None
        finally:
            self._pending.pop(target, None)

    async def _token(self, target, rejected=None):
        cached = self._tokens.get(target)
        if cached is rejected:
            self._tokens.pop(target, None)
        elif cached and time.monotonic() < cached.refresh_at:
            return cached
        if target not in self._pending:
            task = asyncio.create_task(self._exchange(target))
            self._pending[target] = task
            # A caller may time out while another still awaits this refresh.
            task.add_done_callback(lambda done: None if done.cancelled() else done.exception())
        return await asyncio.shield(self._pending[target])

    async def request(
        self, *, audience: str, scopes: frozenset[str], request_id: str, deadline: float,
        send: Callable[[str, str], Awaitable[httpx.Response]],
    ) -> httpx.Response:
        """Call send(access_token, request_id) under one absolute event-loop deadline."""
        _target(audience, scopes)
        if not isinstance(request_id, str) or not request_id.strip():
            raise ValueError("Missing request_id")
        if not asyncio.get_running_loop().time() < deadline < float("inf"):
            raise ServiceUnavailable()
        target = (audience, scopes)
        try:
            async with asyncio.timeout_at(deadline):
                first = await self._token(target)
                response = await send(first.value, request_id)
                if response.status_code != 401:
                    return response
                await response.aclose()
                second = await self._token(target, rejected=first)
                response = await send(second.value, request_id)
                if response.status_code == 401 and self._tokens.get(target) is second:
                    self._tokens.pop(target, None)
                return response
        except TimeoutError:
            raise ServiceUnavailable() from None


def _service_key(setting: str) -> bytes:
    import base64
    import os
    from pathlib import Path
    from cryptography.hazmat.primitives import serialization

    raw = os.environ.get(setting, "").strip()
    filename = os.environ.get(setting + "_FILE", "").strip()
    if bool(raw) == bool(filename):
        raise ValueError(f"Supply exactly one of {setting} or {setting}_FILE")
    try:
        if filename:
            raw = Path(filename).read_text().strip()
        if raw.startswith("{"):
            key = jwt.algorithms.ECAlgorithm.from_jwk(raw)
        else:
            key = serialization.load_der_private_key(base64.b64decode(raw, validate=True), None)
        if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP384R1):
            raise ValueError
        return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption())
    except (OSError, ValueError, KeyError, TypeError, jwt.PyJWTError, OverflowError):
        raise ValueError(f"Invalid {setting}") from None


def configured_client(client_id: str, key_setting: str) -> ServiceTokenClient:
    """Share a token client in this service event loop until the worker restarts."""
    import os

    loop = asyncio.get_running_loop()
    clients = getattr(loop, "_controlplane_service_clients", None)
    if clients is None:
        clients = {}
        loop._controlplane_service_clients = clients
    target = (client_id, key_setting)
    if target not in clients:
        try:
            key = _service_key(key_setting)
            clients[target] = ServiceTokenClient(
                issuer=os.getenv("KEYCLOAK_ISSUER", ""), jwks_url=os.getenv("KEYCLOAK_JWKS_URL", ""),
                client_id=client_id, kid=os.getenv("KEYCLOAK_CLIENT_KEY_ID", ""), private_key=key,
                http=httpx.AsyncClient(trust_env=False, limits=httpx.Limits(max_keepalive_connections=0)),
            )
        except ValueError as error:
            raise HTTPException(503, str(error)) from None
    return clients[target]
