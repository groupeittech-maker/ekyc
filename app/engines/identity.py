"""Identity engine: OCR -> document verification -> structured identity.

OCR only reads what is printed; document verification decides whether the
document looks authentic; identity verification consolidates the result.

Capture-quality failures (unreadable MRZ, missing fields) return RETRY so the
user can re-capture — a blurry photo is not fraud evidence. Retries are
bounded; once attempts are exhausted the check escalates instead of
auto-rejecting a human being on a technicality.
"""

from __future__ import annotations

from datetime import date
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core import runtime_config as runtime
from app.db.base import utcnow
from app.engines import audit
from app.engines.providers import get_ocr_provider
from app.engines.providers.base import OcrResult
from app.models.document import Artifact, Document
from app.models.enums import ArtifactKind, AuditEventType, CheckStatus, DocumentType, Step
from app.models.session import KycSession
from app.services import kyc
from app.services.archive import read_artifact

_IDENTITY_FIELDS = (
    "first_name",
    "last_name",
    "date_of_birth",
    "document_number",
    "nationality",
    "issuing_country",
    "document_type",
    "expiry_date",
    "sex",
)


def _is_expired(expiry: str | None) -> bool:
    if not expiry:
        return False
    try:
        return date.fromisoformat(expiry) < date.today()
    except ValueError:
        return False


def document_attempts(db: Session, session_id: str) -> int:
    """Number of document sides captured so far — bounds recapture loops."""
    return int(
        db.scalar(
            select(func.count(Artifact.id)).where(
                Artifact.session_id == session_id,
                Artifact.kind == ArtifactKind.DOCUMENT_IMAGE.value,
            )
        )
        or 0
    )


_VIZ_NUM_RE = None  # compiled lazily
_OCR_DIGIT_MAP = str.maketrans(
    {"O": "0", "o": "0", "Q": "0", "I": "1", "i": "1", "l": "1", "L": "1",
     "S": "5", "s": "5", "B": "8", "Z": "2", "z": "2", "G": "6", "T": "7"}
)


def _consensus_document_number(raw_text: str) -> str | None:
    """Recover a printed document number by OCR consensus (no-MRZ documents).

    Cards without a machine-readable zone (e.g. NIU) still print their number
    several times on the card. A long digit-dominant token seen at least twice
    across the page — after normalising the usual OCR letter/digit confusions —
    is almost certainly that number. Reported raw form is the most frequent
    OCR rendering; the normalised key only serves to collapse misreads.
    """
    import re
    from collections import Counter, defaultdict

    global _VIZ_NUM_RE
    if _VIZ_NUM_RE is None:
        _VIZ_NUM_RE = re.compile(r"[A-Za-z0-9]{11,16}")

    counts: Counter[str] = Counter()
    raw_forms: dict[str, Counter[str]] = defaultdict(Counter)
    for token in _VIZ_NUM_RE.findall(raw_text):
        norm = token.upper().translate(_OCR_DIGIT_MAP)
        if sum(ch.isdigit() for ch in norm) < 10:
            continue
        counts[norm] += 1
        raw_forms[norm][token] += 1
    if not counts:
        return None
    best_norm, hits = counts.most_common(1)[0]
    if hits < 2:
        return None
    return raw_forms[best_norm].most_common(1)[0][0]


def _extract(images: list[bytes], provider, document_type: str) -> OcrResult:
    """OCR each side (recto then verso); the MRZ of a TD1 card is on the back."""
    best = OcrResult(fields={}, provider=getattr(provider, "name", "unknown"))
    raw_texts: list[str] = []
    side_index = -1
    for index, image in enumerate(images):
        try:
            result = provider.extract(image, document_type)
        except Exception:
            result = OcrResult(fields={}, provider=getattr(provider, "name", "unknown"))
        raw_texts.append(result.raw_text or "")
        if (
            str(document_type) == str(DocumentType.NIU)
            and result.fields
            and not result.fields.get("checks_passed")
        ):
            # A NIU card carries no MRZ: a « MRZ » parsed from its printed text
            # is OCR noise unless every check digit validates strictly. A
            # partial score is no evidence either — single-error correction
            # « fixes » one random check by chance (seen in production: 1/4
            # corrected, score 0.175). Drop it so the no-MRZ path (signals +
            # consensus) applies.
            result = OcrResult(
                fields={}, provider=result.provider, raw_text=result.raw_text
            )
        if result.fields and (side_index < 0 or result.confidence > best.confidence):
            best = result
            side_index = index
    best.raw_text = "\n".join(t for t in raw_texts if t)
    best.fields["mrz_side"] = side_index  # -1 = no MRZ found on any side
    if side_index < 0:
        # No MRZ anywhere (NIU, failed capture): try to recover the printed
        # document number by consensus across both sides. Moderate confidence —
        # corroborated but not checksum-proven.
        number = _consensus_document_number(best.raw_text)
        if number:
            best.fields["document_number"] = number
            best.fields["number_source"] = "viz_consensus"
            best.confidence = max(best.confidence, 0.5)
    return best


def _classify(
    ocr: OcrResult, authenticity, expired: bool, attempts: int
) -> tuple[CheckStatus, str | None]:
    can_retry = attempts < settings.document_max_attempts
    if not ocr.fields:
        # Nothing readable at all — almost always a capture-quality problem.
        return (CheckStatus.RETRY if can_retry else CheckStatus.REVIEW), "UNREADABLE"
    if expired:
        # No recapture will change THIS document's expiry date — but the user
        # may simply hold another, valid document. Recapture stays open within
        # the attempt budget, exactly like any other failure; the reason is
        # surfaced so the user understands what is wrong instead of hitting
        # a dead « non valide » wall.
        return (CheckStatus.RETRY if can_retry else CheckStatus.FAILED), "EXPIRED"
    if not authenticity.authentic:
        # Check-digit failure / weak authenticity may still be OCR noise:
        # allow recapture first, then let the policy decide (reject or review).
        if can_retry:
            return CheckStatus.RETRY, "AUTHENTICITY_LOW"
        return CheckStatus.FAILED, "AUTHENTICITY_FAILED"
    if authenticity.confidence < runtime.get("document_review_threshold"):
        if can_retry:
            return CheckStatus.RETRY, "LOW_CONFIDENCE"
        return CheckStatus.REVIEW, "UNCERTAIN"
    return CheckStatus.PASSED, None


def process_document(
    db: Session, session: KycSession, document: Document, images: list[bytes]
) -> Document:
    provider = get_ocr_provider()
    attempts = document_attempts(db, session.id)

    ocr = _extract(images, provider, document.document_type)
    document.ocr = {
        "fields": ocr.fields,
        "confidence": ocr.confidence,
        "provider": ocr.provider,
    }
    audit.record_event(
        db,
        tenant_id=session.tenant_id,
        session_id=session.id,
        event_type=AuditEventType.OCR_COMPLETED,
        payload={"provider": ocr.provider, "confidence": ocr.confidence},
    )

    # Authenticity signals run on the recto (portrait, ELA); MRZ fields may
    # come from the verso for card-format documents.
    authenticity = provider.check_authenticity(images[0], ocr)
    expired = _is_expired(ocr.fields.get("expiry_date"))
    document.verification = {
        "authentic": authenticity.authentic,
        "confidence": authenticity.confidence,
        "signals": authenticity.signals,
        "expired": expired,
        "provider": authenticity.provider,
    }
    document.confidence = authenticity.confidence
    document.processed_at = utcnow()

    status, reason = _classify(ocr, authenticity, expired, attempts)
    document.status = status

    # LOT E §6.3 — non-personal observation for coverage statistics, and
    # the opt-in sample donation for the calibration dataset.
    _record_observation(db, session, document, ocr, status, reason)
    if (session.consent or {}).get("donate_samples"):
        _donate_samples(document, images, ocr)

    audit.record_event(
        db,
        tenant_id=session.tenant_id,
        session_id=session.id,
        event_type=(
            AuditEventType.DOCUMENT_VERIFIED
            if status == CheckStatus.PASSED
            else AuditEventType.DOCUMENT_REJECTED
        ),
        payload={
            "status": str(status),
            "reason": reason,
            "expired": expired,
            "attempt": attempts,
            "document_id": document.id,
        },
    )

    if status == CheckStatus.PASSED:
        session.identity = {
            **session.identity,
            **{key: ocr.fields.get(key) for key in _IDENTITY_FIELDS if ocr.fields.get(key)},
        }

    kyc.set_check(
        db,
        session,
        Step.DOCUMENT_VERIFICATION,
        status,
        internal={
            "ocr_confidence": ocr.confidence,
            "authenticity_confidence": authenticity.confidence,
            "provider": authenticity.provider,
            "retry_reason": reason,
            "attempt": attempts,
        },
    )
    db.flush()
    return document


def _record_observation(
    db: Session, session: KycSession, document: Document, ocr, status, reason: str
) -> None:
    """Non-personal stats row — labels and outcomes only, no session, no
    tenant, no identity values. A row cannot be tied back to a person."""
    from app.models.document_observation import DocumentObservation

    db.add(
        DocumentObservation(
            document_type=document.document_type,
            mrz_format=ocr.fields.get("mrz_format"),
            issuing_country=ocr.fields.get("issuing_country"),
            status=str(status),
            checks_passed=bool(ocr.fields.get("checks_passed", False)),
            reason=reason or None,
            ocr_confidence=ocr.confidence,
            signals="|".join(str(s) for s in (document.verification or {}).get("signals", []))[:128]
            or None,
        )
    )


def _donate_samples(document: Document, images: list[bytes], ocr) -> None:
    """Export the document images to the calibration dataset — only ever
    reached when the end-user explicitly opted in at consent.

    Filenames are random UUIDs and the sidecar carries labels only
    (format/country/type/timestamp) — no session, no tenant, no PII beyond
    what is printed on the donated document itself."""
    import json as _json
    import uuid as _uuid

    from app.core.config import settings

    root = Path(settings.dataset_donation_dir) / (ocr.fields.get("mrz_format") or "unknown")
    root.mkdir(parents=True, exist_ok=True)
    sample_id = str(_uuid.uuid4())
    for index, image in enumerate(images):
        suffix = {b"\xff\xd8\xff": ".jpg", b"\x89PNG\r\n\x1a\n": ".png"}.get(
            image[:8][:8], ".bin"
        )
        (root / f"{sample_id}-{index}{suffix}").write_bytes(image)
    (root / f"{sample_id}.json").write_text(
        _json.dumps(
            {
                "kind": "donated-sample",
                "document_type": document.document_type,
                "mrz_format": ocr.fields.get("mrz_format"),
                "issuing_country": ocr.fields.get("issuing_country"),
                "checks_passed": ocr.fields.get("checks_passed"),
                "images": len(images),
            },
            indent=2,
        )
    )


def document_image(db: Session, session_id: str) -> tuple[Artifact, bytes] | None:
    """The recto artifact — the side that carries the portrait for face match."""
    document = db.scalars(
        select(Document)
        .where(Document.session_id == session_id)
        .order_by(
            # Decided documents first: an unprocessed re-upload must not
            # replace the portrait of the document that actually passed.
            Document.status.in_(
                [str(CheckStatus.PASSED), str(CheckStatus.REVIEW)]
            ).desc(),
            Document.created_at.desc(),
        )
    ).first()
    if document is None:
        return None
    artifact = db.get(Artifact, document.artifact_id)
    if artifact is None:
        return None
    return artifact, read_artifact(artifact)
