"""Bearer-token checks for the streamable HTTP transport: a shared secret, or OAuth 2.x access tokens (JWT)."""

from __future__ import annotations

import hmac
import json


class BearerTokenAuth:
    """ASGI middleware: reject HTTP requests that lack ``Authorization: Bearer <token>``."""

    def __init__(self, app, token: str):
        self.app = app
        self._token = token.encode()

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        header = dict(scope["headers"]).get(b"authorization", b"")
        scheme, _, supplied = header.partition(b" ")
        if scheme.lower() == b"bearer" and hmac.compare_digest(supplied.strip(), self._token):
            await self.app(scope, receive, send)
            return
        await _unauthorized(send)


USER_SCOPE_KEY = "warehouse_mcp.user"
METADATA_PATH = "/.well-known/oauth-protected-resource"


def user_from_scope(scope) -> str | None:
    """The authenticated user the auth middleware recorded for this request, if any."""
    return (scope or {}).get(USER_SCOPE_KEY)


async def _unauthorized(
    send, detail: str = "Missing or invalid bearer token.", metadata_url: str | None = None
) -> None:
    body = json.dumps({"error": "unauthorized", "detail": detail}).encode()
    challenge = b'Bearer realm="warehouse-mcp"'
    if metadata_url:
        challenge += b', resource_metadata="' + metadata_url.encode() + b'"'
    await send(
        {
            "type": "http.response.start",
            "status": 401,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
                (b"www-authenticate", challenge),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


class JWTAuth:
    """ASGI middleware: accept only requests carrying a valid OAuth access token (a signed JWT).

    The token's signature is checked against the issuer's JWKS, and ``iss``, ``aud`` and ``exp`` must
    be present and valid. Optionally, every scope in ``required_scopes`` must be granted (``scope``
    or ``scp`` claim). Failures return the same generic 401 as the shared-token check.
    """

    ALGORITHMS = ("RS256", "RS384", "RS512", "ES256", "ES384", "PS256")

    def __init__(
        self,
        app,
        *,
        jwks_url: str,
        issuer: str,
        audience: str,
        required_scopes=(),
        jwk_client=None,
        resource_url: str | None = None,
    ):
        import jwt

        self.app = app
        self._jwt = jwt
        self._jwks = jwk_client or jwt.PyJWKClient(jwks_url)
        self._issuer = issuer
        self._audience = audience
        self._scopes = frozenset(required_scopes)
        self._resource = resource_url.rstrip("/") if resource_url else None
        self._metadata_url = self._resource + METADATA_PATH if self._resource else None

    def _granted(self, claims: dict) -> set[str]:
        raw = claims.get("scope", claims.get("scp", ()))
        return set(raw.split()) if isinstance(raw, str) else {str(x) for x in raw}

    def verify(self, token: str) -> dict:
        key = self._jwks.get_signing_key_from_jwt(token).key
        claims = self._jwt.decode(
            token,
            key,
            algorithms=list(self.ALGORITHMS),
            audience=self._audience,
            issuer=self._issuer,
            options={"require": ["exp", "iss", "aud"]},
        )
        if not self._scopes <= self._granted(claims):
            raise self._jwt.InvalidTokenError("missing required scope")
        return claims

    def metadata(self) -> dict:
        """RFC 9728 protected resource metadata: tells clients which issuer to get a token from."""
        doc = {
            "resource": self._resource,
            "authorization_servers": [self._issuer],
            "bearer_methods_supported": ["header"],
        }
        if self._scopes:
            doc["scopes_supported"] = sorted(self._scopes)
        return doc

    async def _send_metadata(self, send) -> None:
        body = json.dumps(self.metadata()).encode()
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())],
            }
        )
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        # Discovery is public by design: it only names the issuer.
        if self._resource and scope.get("method") == "GET" and scope.get("path") == METADATA_PATH:
            await self._send_metadata(send)
            return
        header = dict(scope["headers"]).get(b"authorization", b"").decode("latin-1")
        scheme, _, token = header.partition(" ")
        if scheme.lower() == "bearer" and token.strip():
            try:
                claims = self.verify(token.strip())
            except self._jwt.PyJWTError:
                pass
            else:
                sub = claims.get("sub")
                if sub is not None:
                    scope[USER_SCOPE_KEY] = str(sub)
                await self.app(scope, receive, send)
                return
        await _unauthorized(send, metadata_url=self._metadata_url)
