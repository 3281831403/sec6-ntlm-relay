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


def _equal_constant_time(submitted, expected):
    """Compare two hex strings in full without leaking timing information.

    ``hmac.compare_digest`` only accepts ASCII strings, so anything that is not
    a plain ASCII string simply does not match.
    """
    if not isinstance(submitted, str):
        return False
    try:
        return hmac.compare_digest(submitted, expected)
    except TypeError:
        return False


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

    # 1. flags: NTLM, extended session security, signing and sealing are all
    #    mandatory.  Any missing bit means the message cannot be trusted to be
    #    bound to this session.
    flags = auth.get("flags")
    if isinstance(flags, bool) or not isinstance(flags, int):
        return _fail("flags")
    required_flags = (
        NEGOTIATE_NTLM | NEGOTIATE_EXTENDED | NEGOTIATE_SIGN | NEGOTIATE_SEAL
    )
    if (flags & required_flags) != required_flags:
        return _fail("flags")

    # 2. user: must be a non-empty string and must not be an anonymous login.
    user = auth.get("user")
    if not isinstance(user, str) or not user:
        return _fail("user")
    if user.lower() == "anonymous":
        return _fail("user")

    # 3. domain: when the policy lists allowed domains the message domain must
    #    match exactly (case-insensitive); a missing domain never matches.
    domain = auth.get("domain")
    allowed_domains = policy.get("allowed_domains")
    if allowed_domains is not None:
        if (
            not isinstance(allowed_domains, Sequence)
            or isinstance(allowed_domains, (str, bytes))
        ):
            raise ValueError("policy allowed_domains must be a sequence")
        if not isinstance(domain, str):
            return _fail("domain")
        if domain.lower() not in [
            d.lower() for d in allowed_domains if isinstance(d, str)
        ]:
            return _fail("domain")

    # 4. lm: any LM response content signals downgrade; it must be empty.
    lm_response = auth.get("lm_response")
    if lm_response is None:
        lm_response = b""
    if not isinstance(lm_response, (bytes, bytearray)) or len(lm_response) != 0:
        return _fail("lm")

    # 5. timestamp: integer inside the closed interval [now - skew, now + skew].
    timestamp = auth.get("timestamp")
    if isinstance(timestamp, bool) or not isinstance(timestamp, int):
        return _fail("timestamp")
    if timestamp < now - skew or timestamp > now + skew:
        return _fail("timestamp")

    # 6. spn: the challenge SPN is the name actually used on this connection and
    #    must match one of the allowed SPNs character for character
    #    (case-sensitive).
    spn = challenge.get("spn")
    if not isinstance(spn, str) or not any(
        spn == item for item in allowed_spns if isinstance(item, str)
    ):
        return _fail("spn")

    # 7. channel-binding: must be present and exactly equal to the value derived
    #    from the certificate on this connection.
    cert_hash = challenge.get("cert_hash")
    expected = expected_channel_binding(cert_hash)
    submitted_cb = auth.get("channel_binding")
    if not _equal_constant_time(submitted_cb, expected):
        return _fail("channel-binding")

    # 8. mic: whole-string comparison of the hex HMAC-MD5; a matching prefix is
    #    not sufficient.
    nt_response = auth.get("nt_response")
    if not isinstance(nt_response, (bytes, bytearray)) or not nt_response:
        return _fail("nt-response")
    server_challenge = challenge.get("server_challenge")
    expected_mic = compute_mic(server_challenge, bytes(nt_response), session_key)
    submitted_mic = auth.get("mic")
    if not _equal_constant_time(submitted_mic, expected_mic):
        return _fail("mic")

    # 9. nt-response: at least 48 bytes starting with the v2 fixed header.
    if len(nt_response) < 48 or not bytes(nt_response).startswith(_NT_HEADER):
        return _fail("nt-response")

    return {"ok": True, "reason": None, "user": user}
