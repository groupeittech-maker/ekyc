"""KYC session service: the central object of the platform."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.ids import new_session_id
from app.core.security import new_session_access_token, verify_secret
from app.db.base import utcnow
from app.engines import audit, orchestrator
from app.engines import decision as decision_module
from app.engines.decision import decidable_steps, decide
from app.engines.policy import FlowPolicy, get_policy
from app.models.enums import (
    TERMINAL_STATUSES,
    AuditEventType,
    CheckStatus,
    SessionStatus,
    Step,
)
from app.models.session import KycSession
from app.models.tenant import Tenant


def _models_manifest_version() -> str:
    """Version of the approved biometric model manifest, for the audit trail."""
    import json
    from pathlib import Path

    path = (
        Path(settings.manifest_path).expanduser()
        if settings.manifest_path
        else Path(__file__).resolve().parents[1] / "engines" / "providers" / "models_manifest.json"
    )
    try:
        return str(json.loads(path.read_text(encoding="utf-8")).get("version", "unknown"))
    except Exception:
        return "unknown"


class SessionExpiredError(RuntimeError):
    pass


class SessionClosedError(RuntimeError):
    pass


class ConsentRequiredError(RuntimeError):
    pass


def grant_consent(
    db: Session,
    session: KycSession,
    *,
    policy_version: str,
    ip: str | None,
    user_agent: str | None,
    donate_samples: bool = False,
) -> None:
    session.consent = {
        "accepted": True,
        "at": utcnow().isoformat(),
        "policy_version": policy_version,
        "ip": ip,
        "user_agent": user_agent,
        # Separate, explicit donation opt-in for the calibration dataset —
        # it is never implied by the processing consent itself.
        "donate_samples": bool(donate_samples),
    }
    session.updated_at = utcnow()
    audit.record_event(
        db,
        tenant_id=session.tenant_id,
        session_id=session.id,
        event_type=AuditEventType.CONSENT_GIVEN,
        payload={"policy_version": policy_version},
        actor="END_USER",
        ip=ip,
    )
    db.flush()


def decline_consent(
    db: Session, session: KycSession, *, policy_version: str, ip: str | None
) -> None:
    audit.record_event(
        db,
        tenant_id=session.tenant_id,
        session_id=session.id,
        event_type=AuditEventType.CONSENT_DECLINED,
        payload={"policy_version": policy_version},
        actor="END_USER",
        ip=ip,
    )
    db.flush()


def require_consent(session: KycSession) -> None:
    """Capture steps are gated on explicit end-user consent when the flow
    requires it — consent is part of the evidence dossier, not a formality."""
    if policy_of(session).requires_consent and not (session.consent or {}).get("accepted"):
        raise ConsentRequiredError("End-user consent is required before data capture")


def create_session(
    db: Session,
    *,
    tenant: Tenant,
    flow: str,
    customer_reference: str | None,
    metadata: dict[str, Any] | None = None,
    jurisdiction: str | None = None,
    ip: str | None = None,
) -> tuple[KycSession, str]:
    policy = get_policy(flow)
    if tenant.allowed_flows and flow not in tenant.allowed_flows:
        raise PermissionError(f"Flow {flow} is not enabled for this tenant")

    # Regulatory orchestration: explicit policy, snapshotted on the session
    # and hashed into the audit chain — never inferred from the document.
    profile = orchestrator.resolve(tenant, requested=jurisdiction)

    token, token_hash = new_session_access_token()
    session = KycSession(
        id=new_session_id(),
        tenant_id=tenant.id,
        customer_reference=customer_reference,
        flow=policy.name,
        status=SessionStatus.CREATED,
        access_token_hash=token_hash,
        expires_at=utcnow() + timedelta(seconds=settings.session_ttl_seconds),
        jurisdiction=profile.jurisdiction,
        vault_profile=profile.vault_profile,
        retention_days=profile.retention_days,
        tsa_policy=profile.tsa_policy,
        signature_level=profile.signature_level,
        identity={},
        checks={str(step): CheckStatus.PENDING for step in decidable_steps(policy)},
        internal={},
        metadata_=metadata or {},
        reasons=[],
    )
    db.add(session)
    db.flush()

    audit.record_event(
        db,
        tenant_id=tenant.id,
        session_id=session.id,
        event_type=AuditEventType.KYC_SESSION_CREATED,
        payload={
            "flow": policy.name,
            "customer_reference": customer_reference,
            "jurisdiction": profile.jurisdiction,
            "jurisdiction_source": profile.source,
            "vault_profile": profile.vault_profile,
            "retention_days": profile.retention_days,
            "tsa_policy": profile.tsa_policy,
            "signature_level": profile.signature_level,
        },
        actor="TENANT",
        ip=ip,
    )
    return session, token


def verification_url(session: KycSession, token: str) -> str:
    return f"{settings.base_url.rstrip('/')}/verify/{session.id}?token={token}"


def authenticate_session(session: KycSession, token: str) -> None:
    if not verify_secret(token, session.access_token_hash):
        raise PermissionError("Invalid session token")
    ensure_active(session)


def ensure_active(session: KycSession) -> None:
    if session.status in {
        SessionStatus.VERIFIED,
        SessionStatus.REJECTED,
        SessionStatus.REVIEW,
        SessionStatus.EXPIRED,
    }:
        raise SessionClosedError(f"Session is already {session.status}")
    if session.expires_at <= utcnow():
        raise SessionExpiredError("Session expired")


def policy_of(session: KycSession) -> FlowPolicy:
    return get_policy(session.flow)


def lock_session(db: Session, session_id: str) -> KycSession:
    """Serialize read-modify-write of a session row across workers.

    Two workers (document + selfie tasks) finish at the same time and each does
    ``checks = dict(session.checks); checks[step] = ...; session.checks = checks``
    — the second write loses the first. The UPDATE below acquires the row lock
    *before* the merge: on PostgreSQL it is a FOR UPDATE row lock, on SQLite the
    database writer lock. A concurrent transaction then waits for the first to
    commit, and ``populate_existing`` makes the subsequent SELECT re-read the
    *committed* state instead of the identity-map copy — the merge sees both
    checks instead of one clobbering the other.
    """
    db.flush()  # push pending writes first — populate_existing would drop them
    db.execute(update(KycSession).where(KycSession.id == session_id).values(updated_at=utcnow()))
    return db.scalars(
        select(KycSession)
        .where(KycSession.id == session_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).one()


def set_check(
    db: Session,
    session: KycSession,
    step: Step,
    status: CheckStatus,
    *,
    internal: dict[str, Any] | None = None,
) -> None:
    session = lock_session(db, session.id)
    checks = dict(session.checks)
    checks[str(step)] = str(status)
    session.checks = checks
    if internal:
        merged = dict(session.internal)
        merged[str(step)] = internal
        session.internal = merged
    if session.status == SessionStatus.CREATED:
        session.status = SessionStatus.IN_PROGRESS
    db.flush()


# Status transitions the platform itself may produce. Terminal statuses only
# self-transition: a finished decision is immutable through evaluate() and can
# only be corrected by the explicit, audited `override_decision` operation.
_ALLOWED_TRANSITIONS: dict[SessionStatus, set[SessionStatus]] = {
    SessionStatus.CREATED: {
        SessionStatus.CREATED,
        SessionStatus.IN_PROGRESS,
        SessionStatus.EXPIRED,
    },
    SessionStatus.IN_PROGRESS: {
        SessionStatus.IN_PROGRESS,
        SessionStatus.PROCESSING,
        SessionStatus.VERIFIED,
        SessionStatus.REJECTED,
        SessionStatus.REVIEW,
        SessionStatus.EXPIRED,
    },
    SessionStatus.PROCESSING: {
        SessionStatus.IN_PROGRESS,
        SessionStatus.VERIFIED,
        SessionStatus.REJECTED,
        SessionStatus.REVIEW,
        SessionStatus.EXPIRED,
    },
}


def _transition_allowed(current: SessionStatus, target: SessionStatus) -> bool:
    if current in TERMINAL_STATUSES:
        return current == target  # idempotent same-status re-evaluation
    return target in _ALLOWED_TRANSITIONS.get(current, set())


def evaluate(db: Session, session: KycSession) -> SessionStatus:
    """Re-run the decision engine and close the session when it is complete.

    Runs under the session row lock: concurrent evaluations serialize, the
    second one reads the committed checks and becomes an idempotent no-op.
    A terminal status is never silently overridden (R3): a late re-evaluation
    computing a different verdict records a DECISION_BLOCKED audit event and
    emits no webhook — the stored decision stands.
    """
    session = lock_session(db, session.id)
    policy = policy_of(session)

    # Fraud signals run once every required check has a value — before the
    # decision so decide() can weigh them. Skipped on terminal sessions:
    # re-evaluation is an idempotent no-op, so no extra audit noise.
    open_checks = [
        step
        for step in decidable_steps(policy)
        if session.checks.get(str(step), CheckStatus.PENDING)
        in (CheckStatus.PENDING, CheckStatus.RETRY)
    ]
    if not open_checks and session.status not in TERMINAL_STATUSES:
        from app.engines import fraud

        result = fraud.scan(db, session)
        merged_internal = dict(session.internal)
        if merged_internal.get("fraud") != result:
            merged_internal["fraud"] = result
            session.internal = merged_internal
            if result["signals"]:
                audit.record_event(
                    db,
                    tenant_id=session.tenant_id,
                    session_id=session.id,
                    event_type=AuditEventType.FRAUD_SIGNAL,
                    payload={"level": result["level"], "signals": result["signals"]},
                )

    decision = decide(policy, session.checks, session.internal or {})
    previous_status = SessionStatus(str(session.status))

    if not _transition_allowed(previous_status, decision.status):
        audit.record_event(
            db,
            tenant_id=session.tenant_id,
            session_id=session.id,
            event_type=AuditEventType.DECISION_BLOCKED,
            payload={
                "current_status": str(previous_status),
                "attempted_status": str(decision.status),
                "reasons": decision.reasons,
            },
        )
        db.flush()
        return previous_status

    session.status = decision.status
    session.reasons = decision.reasons if decision.completed else []
    session.updated_at = utcnow()

    merged = dict(session.internal)
    merged["risk"] = {
        "score": decision.score,
        "level": decision.risk_level,
    }
    session.internal = merged

    if decision.completed and session.completed_at is None:
        session.completed_at = utcnow()
        audit.record_event(
            db,
            tenant_id=session.tenant_id,
            session_id=session.id,
            event_type=AuditEventType.KYC_DECISION,
            payload={
                "status": str(decision.status),
                "reasons": decision.reasons,
                "score": decision.score,
                "risk_level": decision.risk_level,
                # Reproducibility: which ruleset, providers and models decided.
                "rules_version": decision_module.RULES_VERSION,
                "policy_version": policy.policy_version,
                "providers": {
                    "ocr": settings.ocr_provider,
                    "face": settings.face_provider,
                    "otp": settings.otp_provider,
                },
                "models_version": _models_manifest_version(),
                "thresholds": {
                    "face_match": settings.face_match_threshold,
                    "liveness": settings.liveness_threshold,
                    "document_review": settings.document_review_threshold,
                    "risk_accept": settings.risk_accept_threshold,
                    "risk_review": settings.risk_review_threshold,
                },
            },
        )
    db.flush()

    if decision.completed and previous_status != decision.status:
        from app.services.webhooks import queue_session_event

        queue_session_event(db, session)
    return decision.status


def override_decision(
    db: Session,
    session: KycSession,
    status: SessionStatus | str,
    *,
    reason: str,
    actor: str = "ADMIN",
) -> SessionStatus:
    """Explicit, audited correction of a terminal decision.

    evaluate() cannot do this — only an operator-driven override may move a
    session out of a final status. The override is recorded as its own event
    (never disguised as an engine decision) and emits the webhook matching the
    *new* stored status, so notifications always mirror the committed state.
    """
    target = SessionStatus(status)
    if target not in TERMINAL_STATUSES:
        raise ValueError(f"Override target must be terminal, got {target}")
    session = lock_session(db, session.id)
    previous = session.status
    session.status = target
    session.completed_at = session.completed_at or utcnow()
    session.updated_at = utcnow()
    audit.record_event(
        db,
        tenant_id=session.tenant_id,
        session_id=session.id,
        event_type=AuditEventType.DECISION_OVERRIDDEN,
        payload={"previous_status": str(previous), "status": str(target), "reason": reason},
        actor=actor,
    )
    db.flush()
    if str(previous) != str(target):
        from app.services.webhooks import queue_session_event

        queue_session_event(db, session)
    return target


def expire(db: Session, session: KycSession) -> None:
    """Close a session whose TTL elapsed — used by the reconciliation sweep."""
    session = lock_session(db, session.id)
    if session.status in TERMINAL_STATUSES or session.expires_at > utcnow():
        return
    session.status = SessionStatus.EXPIRED
    session.updated_at = utcnow()
    audit.record_event(
        db,
        tenant_id=session.tenant_id,
        session_id=session.id,
        event_type=AuditEventType.SESSION_EXPIRED,
        payload={"expired_at": session.expires_at.isoformat()},
    )
    db.flush()
    from app.services.webhooks import queue_session_event

    queue_session_event(db, session)


# Per-check fields safe to expose to the tenant for manual review —
# engine internals (antispoof features, gateway responses) stay server-side.
_CHECK_DETAIL_KEYS = {
    "score", "provider", "reason", "attempts", "skipped", "status",
    "ocr_confidence", "authentic", "mode",
}


def check_details(session: KycSession) -> dict[str, Any]:
    """Filtered per-step diagnostics (score, provider, reason) for review."""
    details: dict[str, Any] = {}
    for step, data in (session.internal or {}).items():
        if not isinstance(data, dict):
            continue
        details[step] = {
            key: value
            for key, value in data.items()
            if key in _CHECK_DETAIL_KEYS and isinstance(value, (str, int, float, bool))
        }
    return details


def public_result(session: KycSession, *, include_identity: bool = True) -> dict[str, Any]:
    """Data minimisation: tenants only get what they need to decide."""
    identity_fields = ("first_name", "last_name", "date_of_birth", "nationality", "document_type")
    result: dict[str, Any] = {
        "session_id": session.id,
        "customer_reference": session.customer_reference,
        "flow": session.flow,
        "jurisdiction": session.jurisdiction,
        "status": session.status,
        "checks": session.checks,
        "check_details": check_details(session),
        "reasons": session.reasons,
        "created_at": session.created_at,
        "completed_at": session.completed_at,
    }
    if include_identity and session.status in {SessionStatus.VERIFIED, SessionStatus.REVIEW}:
        result["identity"] = {
            key: session.identity.get(key) for key in identity_fields if session.identity.get(key)
        }
    else:
        result["identity"] = None

    risk = (session.internal or {}).get("risk", {})
    result["risk_score"] = risk.get("score")
    return result
