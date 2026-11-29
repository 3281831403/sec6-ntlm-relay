"""Public smoke tests for NTLM authenticate validation."""

from __future__ import annotations

from ntlmrelay import compute_mic, expected_channel_binding, validate_authenticate

CERT_HASH = b"cert-hash"
SESSION_KEY = b"session-key-1"
NT_RESPONSE = b"\x01\x01\x00\x00" + b"\x00" * 44
FLAGS = 0x00000010 | 0x00000020 | 0x00000200 | 0x00080000
SPN = "http/sp.example.com"


def challenge(**overrides):
    value = {"server_challenge": b"12345678", "cert_hash": CERT_HASH, "spn": SPN}
    value.update(overrides)
    return value


def policy(**overrides):
    value = {
        "now": 1000,
        "max_skew": 300,
        "session_key": SESSION_KEY,
        "allowed_spns": [SPN],
        "allowed_domains": ["CORP"],
    }
    value.update(overrides)
    return value


def auth(**overrides):
    value = {
        "flags": FLAGS,
        "user": "alice",
        "domain": "CORP",
        "nt_response": NT_RESPONSE,
        "lm_response": b"",
        "mic": compute_mic(b"12345678", NT_RESPONSE, SESSION_KEY),
        "channel_binding": expected_channel_binding(CERT_HASH),
        "timestamp": 1000,
    }
    value.update(overrides)
    return value


def test_empty_user_is_refused():
    result = validate_authenticate(auth(user=""), challenge(), policy())

    assert result["ok"] is False
    assert result["reason"] == "user"


def test_lm_response_is_refused():
    result = validate_authenticate(auth(lm_response=b"lm-hash"), challenge(), policy())

    assert result["ok"] is False
    assert result["reason"] == "lm"


def test_missing_channel_binding_is_refused():
    result = validate_authenticate(auth(channel_binding=None), challenge(), policy())

    assert result["ok"] is False
    assert result["reason"] == "channel-binding"


def test_spn_is_matched_exactly():
    result = validate_authenticate(
        auth(), challenge(spn="HTTP/SP.EXAMPLE.COM"), policy()
    )

    assert result["ok"] is False
    assert result["reason"] == "spn"


def test_short_nt_response_is_refused():
    short = b"\x01\x01\x00\x00" + b"\x00" * 20
    result = validate_authenticate(
        auth(
            nt_response=short,
            mic=compute_mic(b"12345678", short, SESSION_KEY),
        ),
        challenge(),
        policy(),
    )

    assert result["ok"] is False
    assert result["reason"] == "nt-response"