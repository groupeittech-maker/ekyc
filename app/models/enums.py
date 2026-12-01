from enum import Enum


class StrEnum(str, Enum):
    def __str__(self) -> str:
        return str(self.value)


class SessionStatus(StrEnum):
    CREATED = "CREATED"
    IN_PROGRESS = "IN_PROGRESS"
    PROCESSING = "PROCESSING"
    VERIFIED = "VERIFIED"
    REJECTED = "REJECTED"
    REVIEW = "REVIEW"
    EXPIRED = "EXPIRED"


TERMINAL_STATUSES = {
    SessionStatus.VERIFIED,
    SessionStatus.REJECTED,
    SessionStatus.REVIEW,
    SessionStatus.EXPIRED,
}


class CheckStatus(StrEnum):
    PENDING = "PENDING"
    PASSED = "PASSED"
    FAILED = "FAILED"
    REVIEW = "REVIEW"
    SKIPPED = "SKIPPED"
    # Capture-quality problem: the user may re-submit (bounded attempts),
    # distinct from FAILED — a blurry photo is not fraud evidence.
    RETRY = "RETRY"


OPEN_CHECK_STATUSES = {CheckStatus.PENDING, CheckStatus.RETRY}


class Step(StrEnum):
    DOCUMENT = "DOCUMENT"
    OCR = "OCR"
    DOCUMENT_VERIFICATION = "DOCUMENT_VERIFICATION"
    SELFIE = "SELFIE"
    LIVENESS = "LIVENESS"
    FACE_MATCH = "FACE_MATCH"
    OTP = "OTP"
    SIGNATURE = "SIGNATURE"
    # eMRTD chip read (passport NFC): passive authentication of SOD/DG hashes
    # and the CSCA chain. Optional signal — absence of NFC is not a failure.
    NFC = "NFC"


class DocumentType(StrEnum):
    PASSPORT = "PASSPORT"
    NATIONAL_ID = "NATIONAL_ID"
    RESIDENCE_PERMIT = "RESIDENCE_PERMIT"
    DRIVING_LICENSE = "DRIVING_LICENSE"
    # Numéro d'identification unique (carte/contribuable d'Afrique centrale et
    # de l'Ouest) — document sans zone MRZ, vérifié par signaux d'authenticité
    # et portrait.
    NIU = "NIU"


class ArtifactKind(StrEnum):
    DOCUMENT_IMAGE = "DOCUMENT_IMAGE"
    DOCUMENT_VERSO = "DOCUMENT_VERSO"
    SELFIE = "SELFIE"
    # Frames of the active-liveness challenge (not counted as selfie attempts).
    SELFIE_FRAME = "SELFIE_FRAME"
    NFC_COM = "NFC_COM"
    NFC_SOD = "NFC_SOD"
    NFC_DG1 = "NFC_DG1"
    NFC_DG2 = "NFC_DG2"
    CONTRACT = "CONTRACT"
    SIGNED_CONTRACT = "SIGNED_CONTRACT"
    TIMESTAMP_TOKEN = "TIMESTAMP_TOKEN"
    AUDIT_EXPORT = "AUDIT_EXPORT"
    AUDIT_CHECKPOINT = "AUDIT_CHECKPOINT"


class OtpChannel(StrEnum):
    SMS = "SMS"
    EMAIL = "EMAIL"
    WHATSAPP = "WHATSAPP"


class AuditEventType(StrEnum):
    KYC_SESSION_CREATED = "KYC_SESSION_CREATED"
    CONSENT_GIVEN = "CONSENT_GIVEN"
    CONSENT_DECLINED = "CONSENT_DECLINED"
    DOCUMENT_UPLOADED = "DOCUMENT_UPLOADED"
    OCR_COMPLETED = "OCR_COMPLETED"
    DOCUMENT_VERIFIED = "DOCUMENT_VERIFIED"
    DOCUMENT_REJECTED = "DOCUMENT_REJECTED"
    SELFIE_CAPTURED = "SELFIE_CAPTURED"
    LIVENESS_PASSED = "LIVENESS_PASSED"
    LIVENESS_FAILED = "LIVENESS_FAILED"
    FACE_MATCH_PASSED = "FACE_MATCH_PASSED"
    FACE_MATCH_FAILED = "FACE_MATCH_FAILED"
    OTP_SENT = "OTP_SENT"
    OTP_VERIFIED = "OTP_VERIFIED"
    OTP_FAILED = "OTP_FAILED"
    NFC_SUBMITTED = "NFC_SUBMITTED"
    NFC_VERIFIED = "NFC_VERIFIED"
    KYC_DECISION = "KYC_DECISION"
    CONTRACT_GENERATED = "CONTRACT_GENERATED"
    HASH_GENERATED = "HASH_GENERATED"
    DOCUMENT_SIGNED = "DOCUMENT_SIGNED"
    TIMESTAMPED = "TIMESTAMPED"
    DOCUMENT_ARCHIVED = "DOCUMENT_ARCHIVED"
    DATA_PURGED = "DATA_PURGED"
    DECISION_BLOCKED = "DECISION_BLOCKED"
    DECISION_OVERRIDDEN = "DECISION_OVERRIDDEN"
    PROCESSING_FAILED = "PROCESSING_FAILED"
    SESSION_EXPIRED = "SESSION_EXPIRED"
    SESSION_TRANSFER_CREATED = "SESSION_TRANSFER_CREATED"
    SESSION_TRANSFER_USED = "SESSION_TRANSFER_USED"
    # Tenant consulted the session's evidence (artifacts/scores) for review.
    EVIDENCE_ACCESSED = "EVIDENCE_ACCESSED"
    FRAUD_SIGNAL = "FRAUD_SIGNAL"
    WEBHOOK_DELIVERED = "WEBHOOK_DELIVERED"
    WEBHOOK_FAILED = "WEBHOOK_FAILED"
