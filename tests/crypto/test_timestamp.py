from datetime import datetime, timedelta, timezone

import pytest

from c2pa_health_imaging.crypto.keys import generate_keypair
from c2pa_health_imaging.crypto.timestamp import (
    TimestampError,
    build_timestamp_request,
    evaluate_timestamp,
    issue_timestamp_token,
    parse_timestamp_token,
    verify_timestamp_token,
)
from c2pa_health_imaging.manifest import (
    TIMESTAMP_KIND_RFC3161,
    TIMESTAMP_KIND_SELF_ASSERTED,
)

MESSAGE = b"signature-bytes-to-be-timestamped"


@pytest.fixture
def tsa():
    return generate_keypair("Test Timestamp Authority")


def _token(tsa, message=MESSAGE, **kwargs):
    key, cert = tsa
    request = build_timestamp_request(message)
    return issue_timestamp_token(request, key=key, cert=cert, **kwargs)


def test_build_request_does_not_leak_message():
    request = build_timestamp_request(MESSAGE)
    assert MESSAGE not in request


def test_parse_token_exposes_metadata(tsa):
    token = _token(tsa)
    parsed = parse_timestamp_token(token)
    assert parsed.hash_algorithm == "sha256"
    assert parsed.gen_time.tzinfo is not None
    assert len(parsed.message_imprint) == 32


def test_verify_good_token(tsa):
    token = _token(tsa)
    result = verify_timestamp_token(token, MESSAGE)
    assert result.verified
    assert result.gen_time is not None
    assert "Test Timestamp Authority" in (result.tsa_subject or "")


def test_verify_detects_wrong_message(tsa):
    token = _token(tsa)
    result = verify_timestamp_token(token, b"different-message")
    assert not result.verified
    assert "imprint" in result.error


def test_verify_detects_tampered_signature(tsa):
    token = bytearray(_token(tsa))
    # Flip a byte near the end (within the TSA signature) and confirm failure.
    token[-5] ^= 0xFF
    result = verify_timestamp_token(bytes(token), MESSAGE)
    assert not result.verified


def test_verify_pins_authority(tsa):
    key, cert = tsa
    token = _token(tsa)
    assert verify_timestamp_token(token, MESSAGE, tsa_certs=[cert]).verified

    _, other_cert = generate_keypair("Other Authority")
    pinned = verify_timestamp_token(token, MESSAGE, tsa_certs=[other_cert])
    assert not pinned.verified
    assert "trusted timestamp authority" in pinned.error


def test_verify_rejects_expired_tsa_cert(tsa):
    token = _token(tsa)
    future = datetime.now(timezone.utc) + timedelta(days=4000)
    result = verify_timestamp_token(token, MESSAGE, now=future)
    assert not result.verified
    assert "validity window" in result.error


def test_malformed_token_raises_on_parse():
    with pytest.raises(TimestampError):
        parse_timestamp_token(b"not-a-token")


def test_evaluate_rfc3161_requires_token(tsa):
    evaluation = evaluate_timestamp(
        timestamp_kind=TIMESTAMP_KIND_RFC3161,
        asserted_timestamp="2026-01-01T00:00:00+00:00",
        signature=MESSAGE,
        token_der=None,
    )
    assert evaluation.verified is False
    assert evaluation.error is not None


def test_evaluate_rfc3161_uses_token_gen_time(tsa):
    gen_time = datetime(2026, 6, 1, tzinfo=timezone.utc)
    token = _token(tsa, gen_time=gen_time)
    evaluation = evaluate_timestamp(
        timestamp_kind=TIMESTAMP_KIND_RFC3161,
        asserted_timestamp="2026-01-01T00:00:00+00:00",
        signature=MESSAGE,
        token_der=token,
    )
    assert evaluation.verified is True
    assert evaluation.error is None
    assert evaluation.timestamp == gen_time.isoformat()


def test_evaluate_self_asserted_without_token():
    evaluation = evaluate_timestamp(
        timestamp_kind=TIMESTAMP_KIND_SELF_ASSERTED,
        asserted_timestamp="2026-01-01T00:00:00+00:00",
        signature=MESSAGE,
        token_der=None,
    )
    assert evaluation.error is None
    assert evaluation.timestamp == "2026-01-01T00:00:00+00:00"
    assert evaluation.verified is None
