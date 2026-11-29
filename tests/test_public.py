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

def test_all_required_flags_are_enforced():
    for missing in (0x00000010, 0x00000020, 0x00000200, 0x00080000):
        result = validate_authenticate(auth(flags=FLAGS ^ missing), challenge(), policy())
        assert result["ok"] is False
        assert result["reason"] == "flags"


def test_anonymous_user_is_refused():
    result = validate_authenticate(auth(user="anonymous"), challenge(), policy())

    assert result["ok"] is False
    assert result["reason"] == "user"


def test_domain_must_match_when_policy_lists_domains():
    for domain in (None, "OTHER"):
        result = validate_authenticate(auth(domain=domain), challenge(), policy())
        assert result["ok"] is False
        assert result["reason"] == "domain"

    assert validate_authenticate(auth(domain="corp"), challenge(), policy())["ok"] is True


def test_domain_is_unconstrained_without_policy_list():
    result = validate_authenticate(
        auth(domain="ANY"), challenge(), policy(allowed_domains=None)
    )

    assert result["ok"] is True


def test_future_timestamp_is_refused_and_bounds_are_inclusive():
    assert validate_authenticate(auth(timestamp=1301), challenge(), policy())["reason"] == (
        "timestamp"
    )
    assert validate_authenticate(auth(timestamp=699), challenge(), policy())["reason"] == (
        "timestamp"
    )
    for edge in (700, 1300):
        assert validate_authenticate(auth(timestamp=edge), challenge(), policy())["ok"] is True


def test_channel_binding_must_match_exactly():
    result = validate_authenticate(
        auth(channel_binding="00" * 16), challenge(), policy()
    )

    assert result["ok"] is False
    assert result["reason"] == "channel-binding"


def test_channel_binding_from_other_certificate_is_refused():
    result = validate_authenticate(
        auth(channel_binding=expected_channel_binding(b"other-cert")),
        challenge(),
        policy(),
    )

    assert result["ok"] is False
    assert result["reason"] == "channel-binding"


def test_mic_prefix_is_not_enough():
    full = compute_mic(b"12345678", NT_RESPONSE, SESSION_KEY)
    result = validate_authenticate(auth(mic=full[:16]), challenge(), policy())

    assert result["ok"] is False
    assert result["reason"] == "mic"


def test_mic_is_bound_to_this_connections_challenge():
    result = validate_authenticate(
        auth(mic=compute_mic(b"87654321", NT_RESPONSE, SESSION_KEY)),
        challenge(),
        policy(),
    )

    assert result["ok"] is False
    assert result["reason"] == "mic"


def test_nt_response_header_is_checked():
    bad = b"\x02\x02\x00\x00" + b"\x00" * 44
    result = validate_authenticate(
        auth(nt_response=bad, mic=compute_mic(b"12345678", bad, SESSION_KEY)),
        challenge(),
        policy(),
    )

    assert result["ok"] is False
    assert result["reason"] == "nt-response"


def test_check_order_is_stable():
    result = validate_authenticate(
        auth(flags=0, user="", domain=None, lm_response=b"x", timestamp=0),
        challenge(),
        policy(),
    )
    assert result["reason"] == "flags"

    result = validate_authenticate(
        auth(user="", domain=None, lm_response=b"x", timestamp=0),
        challenge(),
        policy(),
    )
    assert result["reason"] == "user"

    result = validate_authenticate(
        auth(domain=None, lm_response=b"x", timestamp=0), challenge(), policy()
    )
    assert result["reason"] == "domain"

    result = validate_authenticate(
        auth(lm_response=b"x", timestamp=0), challenge(), policy()
    )
    assert result["reason"] == "lm"

    result = validate_authenticate(auth(timestamp=0), challenge(), policy())
    assert result["reason"] == "timestamp"
