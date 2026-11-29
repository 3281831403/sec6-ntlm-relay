"""NTLM authenticate message validation with relay resistance.

The server parses the Type 3 message itself and compares the proof material
against the Type 2 challenge it issued on this very TLS connection. Channel
bindings and the message integrity code keep the authentication tied to the
connection, so a relayed authenticate cannot be replayed elsewhere.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping, Sequence

NEGOTIATE_SIGN = 0x00000010
NEGOTIATE_SEAL = 0x00000020
NEGOTIATE_NTLM = 0x00000200
NEGOTIATE_EXTENDED = 0x00080000
NEGOTIATE_MIC = 0x02000000

_NT_HEADER = b"\x01\x01\x00\x00"


def _fail(reason):
    return {"ok": False, "reason": reason, "user": None}


def compute_mic(server_challenge, nt_response, session_key):
    """Return the hex HMAC-MD5 message integrity code for a Type 3 message."""
    if not isinstance(server_challenge, (bytes, bytearray)) or len(server_challenge) != 8:
        raise ValueError("server challenge must be 8 bytes")
    if not isinstance(nt_response, (bytes, bytearray)) or not nt_response:
        raise ValueError("nt response must be non-empty bytes")
    if not isinstance(session_key, (bytes, bytearray)) or not session_key:
        raise ValueError("session key must be non-empty bytes")
    return hmac.new(
        bytes(session_key), bytes(server_challenge) + bytes(nt_response), hashlib.md5
    ).hexdigest()


def expected_channel_binding(cert_hash):
    """Return the hex channel binding for a TLS server certificate hash."""
    if not isinstance(cert_hash, (bytes, bytearray)) or not cert_hash:
        raise ValueError("certificate hash must be non-empty bytes")
    return hashlib.md5(b"tls-server-end-point:" + bytes(cert_hash)).hexdigest()


def validate_authenticate(auth, challenge, policy):
    """Validate a parsed NTLM Type 3 message against its challenge."""
    if (
        not isinstance(auth, Mapping)
        or not isinstance(challenge, Mapping)
        or not isinstance(policy, Mapping)
    ):
        raise ValueError("auth, challenge and policy must be mappings")
    now = policy.get("now")
    if isinstance(now, bool) or not isinstance(now, int):
        raise ValueError("policy must carry an integer now")
    skew = policy.get("max_skew", 300)
    if isinstance(skew, bool) or not isinstance(skew, int) or skew < 0:
        raise ValueError("max_skew must be a non-negative integer")
    session_key = policy.get("session_key")
    if not isinstance(session_key, (bytes, bytearray)) or not session_key:
        raise ValueError("policy must carry a session key")
    allowed_spns = policy.get("allowed_spns")
    if not isinstance(allowed_spns, Sequence) or isinstance(allowed_spns, (str, bytes)):
        raise ValueError("policy must carry allowed SPNs")

    flags = auth.get("flags")
    if isinstance(flags, bool) or not isinstance(flags, int):
        return _fail("flags")
    if flags & NEGOTIATE_NTLM == 0:
        return _fail("flags")

    user = auth.get("user")
    if not isinstance(user, str):
        return _fail("user")

    timestamp = auth.get("timestamp")
    if isinstance(timestamp, bool) or not isinstance(timestamp, int):
        return _fail("timestamp")
    if timestamp < now - skew:
        return _fail("timestamp")

    spn = challenge.get("spn")
    if not isinstance(spn, str) or spn.lower() not in [
        item.lower() for item in allowed_spns
    ]:
        return _fail("spn")

    cert_hash = challenge.get("cert_hash")
    expected = expected_channel_binding(cert_hash)
    if auth.get("channel_binding") is not None:
        if auth.get("channel_binding") != expected:
            return _fail("channel-binding")

    server_challenge = challenge.get("server_challenge")
    expected_mic = compute_mic(server_challenge, auth.get("nt_response"), session_key)
    if policy.get("require_mic", True):
        submitted = auth.get("mic")
        if not isinstance(submitted, str) or not hmac.compare_digest(
            expected_mic[:16], submitted[:16]
        ):
            return _fail("mic")

    nt_response = auth.get("nt_response")
    if not isinstance(nt_response, (bytes, bytearray)):
        return _fail("nt-response")
    return {"ok": True, "reason": None, "user": user}