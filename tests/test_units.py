from __future__ import annotations

import pytest

from app.engines.asn1 import build_timestamp_request
from app.engines.decision import decide
from app.engines.otp import mask_destination
from app.engines.policy import CITIZEN, TRAVEL_INSURANCE, get_policy
from app.engines.providers.mrz import parse_td3
from app.models.enums import CheckStatus, SessionStatus
from tests.conftest import build_passport_mrz


def test_mrz_check_digits_are_validated() -> None:
    line1, line2 = build_passport_mrz().strip().splitlines()
    parsed = parse_td3(line1, line2)

    assert parsed["checks_passed"] is True
    assert parsed["last_name"] == "DOE"
    assert parsed["first_name"] == "JOHN"
    assert parsed["date_of_birth"] == "1990-05-15"
    assert parsed["expiry_date"] == "2030-05-15"


def test_mrz_detects_a_tampered_document_number() -> None:
    line1, line2 = build_passport_mrz().strip().splitlines()
    tampered = line2[:3] + ("9" if line2[3] != "9" else "8") + line2[4:]

    assert parse_td3(line1, tampered)["checks_passed"] is False


@pytest.mark.parametrize(
    ("checks", "expected"),
    [
        ({}, SessionStatus.IN_PROGRESS),
        (
            {"DOCUMENT_VERIFICATION": "PASSED", "LIVENESS": "PASSED", "FACE_MATCH": "PASSED"},
            SessionStatus.IN_PROGRESS,
        ),
        (
            {
                "DOCUMENT_VERIFICATION": "PASSED",
                "LIVENESS": "FAILED",
                "FACE_MATCH": "PASSED",
                "OTP": "PASSED",
            },
            SessionStatus.REJECTED,
        ),
        (
            {
                "DOCUMENT_VERIFICATION": "PASSED",
                "LIVENESS": "PASSED",
                "FACE_MATCH": "FAILED",
                "OTP": "PASSED",
            },
            SessionStatus.REVIEW,
        ),
        (
            {
                "DOCUMENT_VERIFICATION": "PASSED",
                "LIVENESS": "PASSED",
                "FACE_MATCH": "PASSED",
                "OTP": "PASSED",
            },
            SessionStatus.VERIFIED,
        ),
    ],
)
def test_decision_engine(checks: dict[str, str], expected: SessionStatus) -> None:
    assert decide(TRAVEL_INSURANCE, checks).status == expected


_ALL_PASSED = {
    "DOCUMENT_VERIFICATION": "PASSED",
    "LIVENESS": "PASSED",
    "FACE_MATCH": "PASSED",
    "OTP": "PASSED",
}
_COMFORTABLE = {
    "DOCUMENT_VERIFICATION": {"authenticity_confidence": 0.82, "ocr_confidence": 0.95},
    "LIVENESS": {"score": 0.97},
    "FACE_MATCH": {"score": 0.62},
}
# Field case KYC-2026-HU4V90BHNG: NIU card (no MRZ read), authenticity 0.656,
# face match 0.4205 — every step passed, but two of them only just.
_NEAR_THRESHOLD = {
    "DOCUMENT_VERIFICATION": {"authenticity_confidence": 0.6562, "ocr_confidence": 0.0},
    "LIVENESS": {"score": 0.9932},
    "FACE_MATCH": {"score": 0.4205},
}


def test_all_steps_passed_with_margin_is_verified() -> None:
    decision = decide(TRAVEL_INSURANCE, _ALL_PASSED, _COMFORTABLE)

    assert decision.status == SessionStatus.VERIFIED
    assert decision.risk_level == "ACCEPT"


def test_single_borderline_step_is_still_verified_whatever_the_score() -> None:
    internal = {**_COMFORTABLE, "FACE_MATCH": {"score": 0.4205}}

    decision = decide(TRAVEL_INSURANCE, _ALL_PASSED, internal)

    assert decision.status == SessionStatus.VERIFIED


def test_cumulated_borderline_steps_go_to_review() -> None:
    decision = decide(TRAVEL_INSURANCE, _ALL_PASSED, _NEAR_THRESHOLD)

    assert decision.status == SessionStatus.REVIEW
    assert decision.reasons == ["BORDERLINE:DOCUMENT_VERIFICATION,FACE_MATCH"]


def test_document_without_any_read_counts_as_borderline() -> None:
    internal = {
        **_COMFORTABLE,
        "DOCUMENT_VERIFICATION": {"authenticity_confidence": 0.9, "ocr_confidence": 0.0},
        "FACE_MATCH": {"score": 0.40},
    }

    assert decide(TRAVEL_INSURANCE, _ALL_PASSED, internal).status == SessionStatus.REVIEW


def test_all_passed_with_high_fraud_signal_still_goes_to_review() -> None:
    internal = {**_COMFORTABLE, "fraud": {"level": "HIGH", "signals": [{"code": "DOC_REUSE"}]}}

    decision = decide(TRAVEL_INSURANCE, _ALL_PASSED, internal)

    assert decision.status == SessionStatus.REVIEW
    assert decision.reasons == ["FRAUD_SIGNAL:DOC_REUSE"]


def test_reviewable_step_still_forces_review() -> None:
    checks = {**_ALL_PASSED, "DOCUMENT_VERIFICATION": "REVIEW"}

    assert decide(TRAVEL_INSURANCE, checks, _COMFORTABLE).status == SessionStatus.REVIEW


def test_policies_only_require_their_own_steps() -> None:
    decision = decide(CITIZEN, {"DOCUMENT_VERIFICATION": CheckStatus.PASSED, "OTP": "PASSED"})

    assert decision.status == SessionStatus.VERIFIED
    assert get_policy("CITIZEN").requires_signature is False


def test_otp_destination_is_masked() -> None:
    assert mask_destination("+242060000000") == "*********0000"
    assert mask_destination("john.doe@example.com") == "jo******@example.com"


def test_timestamp_request_is_valid_der() -> None:
    request = build_timestamp_request(bytes.fromhex("ab" * 32))

    assert request[0] == 0x30  # SEQUENCE
    assert len(request) == request[1] + 2
