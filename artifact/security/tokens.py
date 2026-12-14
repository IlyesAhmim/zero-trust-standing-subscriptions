"""
Minimal HS256 JSON Web Token mint and verification.

Implemented on the standard library so that the security plane has no
cryptographic dependency beyond ``hashlib`` and ``hmac``. The tokens produced
here are ordinary RFC 7519 JWTs: they can be inspected with any JWT tool and
verified by any HS256 implementation.

These are *bearer* tokens, which are replayable by construction. Binding them to
a client certificate or to a DPoP key is the sound mitigation and is not
implemented; the trust algorithm carries that defence instead, which is weaker.
"""
import base64
import hashlib
import hmac
import json
import time


def _b64url_encode(raw):
    """Base64url-encode bytes without padding, as required by RFC 7515.

    Args:
        raw (bytes): Data to encode.

    Returns:
        str: Base64url representation with trailing '=' removed.
    """
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(text):
    """Decode a base64url string that may be missing its padding.

    Args:
        text (str): Base64url-encoded string.

    Returns:
        bytes: Decoded data.
    """
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def mint(subject, roles, secret, ttl_seconds, extra_claims=None):
    """Create a signed HS256 access token.

    Args:
        subject (str): Value of the ``sub`` claim, i.e. the client identifier.
        roles (list[str]): Roles granted to the subject, carried in ``roles``.
        secret (str): Shared signing secret.
        ttl_seconds (int): Lifetime of the token in seconds.
        extra_claims (dict | None): Additional claims merged into the payload.

    Returns:
        str: The encoded ``header.payload.signature`` token.
    """
    issued_at = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": subject,
        "roles": roles,
        "iat": issued_at,
        "exp": issued_at + ttl_seconds,
        "jti": _b64url_encode(hashlib.sha256(
            f"{subject}{issued_at}{time.perf_counter_ns()}".encode()).digest()[:12]),
    }
    if extra_claims:
        payload.update(extra_claims)

    signing_input = f"{_b64url_encode(json.dumps(header, separators=(',', ':')).encode())}." \
                    f"{_b64url_encode(json.dumps(payload, separators=(',', ':')).encode())}"
    signature = hmac.new(secret.encode(), signing_input.encode(), hashlib.sha256).digest()
    return f"{signing_input}.{_b64url_encode(signature)}"


def verify(token, secret, now=None):
    """Verify a token's signature and expiry.

    Args:
        token (str): Encoded JWT.
        secret (str): Shared signing secret.
        now (float | None): Unix timestamp used for the expiry check. Defaults
            to the current time; overridable so that tests can force expiry.

    Returns:
        tuple[bool, dict | str]: ``(True, claims)`` when the token is valid, or
        ``(False, reason)`` with a short machine-readable reason otherwise. The
        reasons are ``malformed``, ``bad_signature`` and ``expired``.
    """
    parts = token.split(".")
    if len(parts) != 3:
        return False, "malformed"

    signing_input = f"{parts[0]}.{parts[1]}"
    expected = hmac.new(secret.encode(), signing_input.encode(), hashlib.sha256).digest()
    if not hmac.compare_digest(_b64url_encode(expected), parts[2]):
        return False, "bad_signature"

    try:
        claims = json.loads(_b64url_decode(parts[1]))
    except (ValueError, json.JSONDecodeError):
        return False, "malformed"

    reference_time = time.time() if now is None else now
    if claims.get("exp", 0) < reference_time:
        return False, "expired"

    return True, claims
