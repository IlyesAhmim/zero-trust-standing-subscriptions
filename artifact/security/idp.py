"""
Identity Provider of the security plane.

Implements the two OAuth 2.0 grants the architecture uses:

* ``client_credentials`` for gateways, which are pre-registered machine clients
  on the north-bound ingestion path;
* ``password`` for data consumers, which carry roles on the south-bound
  consumption path.

It also exposes an introspection endpoint, which is what the Policy Enforcement
Point calls to validate a presented token and to retrieve the subject's
attributes and roles.

Endpoints
    ``POST /oauth2/token``       issue an access token
    ``POST /oauth2/introspect``  validate a token, return its claims
    ``GET  /health``             liveness probe
"""
import json
import logging
import urllib.parse

from config.config import REGISTERED_CLIENTS, TOKEN_SECRET, TOKEN_TTL_SECONDS
from security import tokens
import sys

from config.config import IDP_PORT
from security.service import JsonRequestHandler, serve_forever, serve_in_thread

logger = logging.getLogger(__name__)


class IdentityProviderHandler(JsonRequestHandler):
    """Request handler implementing the token and introspection endpoints."""

    #: Counter of tokens issued, read by the experiment runners.
    issued_tokens = 0

    def handle_request(self, method, path, body, headers):
        """Route to the token or introspection endpoint.

        Args:
            method (str): HTTP verb.
            path (str): Request path.
            body (bytes): Raw request body.
            headers (email.message.Message): Request headers.

        Returns:
            tuple[int, dict]: Status and JSON payload.
        """
        route = path.split("?")[0]
        if method == "GET" and route == "/health":
            return 200, {"status": "up"}
        if method == "POST" and route == "/oauth2/token":
            return self._issue_token(body)
        if method == "POST" and route == "/oauth2/introspect":
            return self._introspect(body)
        return 404, {"error": "not_found"}

    def _issue_token(self, body):
        """Validate client credentials and mint an access token.

        Accepts either a JSON body or the ``application/x-www-form-urlencoded``
        encoding of RFC 6749.

        Args:
            body (bytes): Raw request body.

        Returns:
            tuple[int, dict]: ``200`` with the token, or ``401`` on bad
            credentials, or ``400`` on an unsupported grant.
        """
        params = _parse_credentials(body)
        grant_type = params.get("grant_type", "client_credentials")
        if grant_type not in ("client_credentials", "password"):
            return 400, {"error": "unsupported_grant_type"}

        client_id = params.get("client_id") or params.get("username")
        secret = params.get("client_secret") or params.get("password")

        registration = REGISTERED_CLIENTS.get(client_id)
        if registration is None or registration[0] != secret:
            logger.info("Token request refused for client %r", client_id)
            return 401, {"error": "invalid_client"}

        _, roles = registration
        token = tokens.mint(
            subject=client_id,
            roles=roles,
            secret=TOKEN_SECRET,
            ttl_seconds=TOKEN_TTL_SECONDS,
            extra_claims={"grant": grant_type},
        )
        IdentityProviderHandler.issued_tokens += 1
        return 200, {
            "access_token": token,
            "token_type": "Bearer",
            "expires_in": TOKEN_TTL_SECONDS,
        }

    def _introspect(self, body):
        """Verify a token and return its claims.

        Mirrors RFC 7662: the response always carries ``active``, and a rejected
        token carries a ``reason`` so that the caller can distinguish an expired
        token from a forged one. That distinction matters for E6.

        Args:
            body (bytes): JSON body carrying a ``token`` field.

        Returns:
            tuple[int, dict]: ``200`` with the introspection result.
        """
        try:
            payload = json.loads(body or b"{}")
        except (ValueError, json.JSONDecodeError):
            return 400, {"error": "invalid_request"}

        token = payload.get("token", "")
        valid, result = tokens.verify(token, TOKEN_SECRET)
        if not valid:
            return 200, {"active": False, "reason": result}
        return 200, {
            "active": True,
            "sub": result["sub"],
            "roles": result.get("roles", []),
            "exp": result["exp"],
            "jti": result.get("jti"),
            "grant": result.get("grant"),
        }


def _parse_credentials(body):
    """Decode a token request body in either JSON or form encoding.

    Args:
        body (bytes): Raw request body.

    Returns:
        dict[str, str]: Flat parameter mapping, empty when the body is unusable.
    """
    if not body:
        return {}
    text = body.decode(errors="replace")
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return {key: str(value) for key, value in parsed.items()}
    except (ValueError, json.JSONDecodeError):
        pass
    return {key: values[0] for key, values in urllib.parse.parse_qs(text).items()}


def start(port):
    """Start the Identity Provider.

    Args:
        port (int): TCP port to listen on.

    Returns:
        ThreadingHTTPServer: The running server.
    """
    logger.info("Identity Provider starting on port %d", port)
    return serve_in_thread(IdentityProviderHandler, port)


def main():
    """Container entry point."""
    logging.basicConfig(level=logging.INFO, stream=sys.stdout,
                        format="%(asctime)s %(levelname)s idp | %(message)s")
    serve_forever(IdentityProviderHandler, IDP_PORT)


if __name__ == "__main__":
    main()
