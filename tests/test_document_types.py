
"""Document-type coverage of the travel-insurance flow: passport plus
recto-verso cards (national ID, NIU)."""

from app.engines.policy import TRAVEL_INSURANCE
from app.models.enums import DocumentType


def test_travel_insurance_accepts_cards() -> None:
    assert DocumentType.PASSPORT in TRAVEL_INSURANCE.accepted_documents
    assert DocumentType.NATIONAL_ID in TRAVEL_INSURANCE.accepted_documents
    assert DocumentType.NIU in TRAVEL_INSURANCE.accepted_documents


def test_niu_is_a_document_type() -> None:
    assert str(DocumentType.NIU) == "NIU"
