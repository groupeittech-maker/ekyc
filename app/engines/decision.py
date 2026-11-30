"""KYC Decision Engine: turns per-step results into a single status and score.

Blocking conditions and risk signals stay separate — a strong face match can
never compensate a failed check:

    any REQUIRED step FAILED and not reviewable   -> REJECTED
    any step FAILED marked reviewable / REVIEW    -> REVIEW
    any step PENDING or RETRY                     -> IN_PROGRESS
    optional step (e.g. NFC) submitted & FAILED   -> REJECTED
    every active step PASSED                      -> VERIFIED
                                                     (unless a HIGH fraud signal,
                                                     or >= 2 steps passed only
                                                     just -> REVIEW BORDERLINE)
    otherwise the informational score maps to
    ACCEPT / REVIEW / REJECT at the thresholds.

Each step already applies its own calibrated pass threshold, so a session
where every step PASSED is accepted outright: the weighted score sums raw
confidences (a face match passing at 0.42 contributes 42 % of its weight)
and would send every clean-but-near-threshold session to manual review.
One near-threshold step is normal; several at once is the weak-identity
pattern the score was meant to catch — that combination goes to review.

``RULES_VERSION`` is recorded in every KYC_DECISION audit event so a past
decision can always be traced back to the exact ruleset that produced it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from app.core.config import settings
from app.core import runtime_config as runtime
from app.engines.policy import FlowPolicy
from app.models.enums import CheckStatus, SessionStatus, Step

# Bump whenever the decision semantics below change — recorded in every
# KYC_DECISION audit event for reproducibility.
RULES_VERSION = "1.3"

# Steps handled by other engines and not reported on their own.
_HIDDEN_STEPS = {Step.OCR, Step.SELFIE, Step.DOCUMENT}

# Steps that always trigger a hard rejection, no matter the global score.
_HARD_REJECT_STEPS = {Step.LIVENESS}

# Business weights for the overall confidence score. They sum to 100.
_STEP_WEIGHTS: dict[Step, float] = {
    Step.DOCUMENT_VERIFICATION: 30.0,
    Step.LIVENESS: 25.0,
    Step.FACE_MATCH: 25.0,
    Step.OTP: 15.0,
    Step.SIGNATURE: 5.0,
    Step.NFC: 15.0,  # optional — only weighed when the chip was actually read
}


@dataclass
class StepContribution:
    step: str
    status: str
    weight: float
    confidence: float
    score: float


@dataclass
class Decision:
    status: SessionStatus
    reasons: list[str]
    completed: bool
    score: float = 0.0
    risk_level: str = "UNKNOWN"
    contributions: list[StepContribution] = field(default_factory=list)


def decidable_steps(policy: FlowPolicy) -> list[Step]:
    return [step for step in policy.steps if step not in _HIDDEN_STEPS]


def _active_steps(policy: FlowPolicy, checks: dict[str, str]) -> list[Step]:
    """Required steps plus optional steps that were actually attempted.

    An optional step absent from ``checks`` (e.g. no NFC-capable device) is
    ignored entirely — missing NFC is not fraud. Once submitted it gates like
    a normal step, and a FAILED optional step is fraud evidence (hard reject).
    """
    steps = decidable_steps(policy)
    for step in policy.optional_steps:
        if step in checks and step not in steps:
            steps.append(step)
    return steps


def _step_confidence(step: Step, status: str, internal: dict[str, Any] | None) -> float:
    data = (internal or {}).get(str(step), {})
    if status in (str(CheckStatus.PASSED), str(CheckStatus.REVIEW)):
        if step == Step.DOCUMENT_VERIFICATION:
            return float(
                data.get(
                    "authenticity_confidence",
                    data.get("ocr_confidence", 0.5 if status == str(CheckStatus.REVIEW) else 1.0),
                )
            )
        if step in (Step.LIVENESS, Step.FACE_MATCH):
            return float(data.get("score", 0.5 if status == str(CheckStatus.REVIEW) else 1.0))
        if step == Step.OTP:
            return 1.0 if status == str(CheckStatus.PASSED) else 0.5
        return 0.5 if status == str(CheckStatus.REVIEW) else 1.0
    if status == str(CheckStatus.FAILED):
        return 0.0
    return 0.0


def _compute_risk(
    policy: FlowPolicy,
    checks: dict[str, str],
    internal: dict[str, Any] | None,
    steps: list[Step],
) -> tuple[float, list[StepContribution]]:
    contributions: list[StepContribution] = []
    total = 0.0
    weighted = 0.0
    for step in steps:
        status = checks.get(str(step), CheckStatus.PENDING)
        if str(status) in (str(CheckStatus.PENDING), str(CheckStatus.SKIPPED)):
            continue
        weight = _STEP_WEIGHTS.get(step, 10.0)
        confidence = _step_confidence(step, str(status), internal)
        contributions.append(
            StepContribution(
                step=str(step),
                status=str(status),
                weight=weight,
                confidence=confidence,
                score=round(confidence * weight, 2),
            )
        )
        total += weight
        weighted += confidence * weight
    if total == 0:
        return 0.0, contributions
    return round((weighted / total) * 100, 2), contributions


def _borderline_steps(steps: list[Step], internal: dict[str, Any] | None) -> list[str]:
    """Steps that PASSED but sit below their « comfortable » margin.

    A document verified without any MRZ/OCR read (e.g. NIU card) carries no
    machine-read identity data: it counts as borderline too.
    """
    data = internal or {}
    out: list[str] = []
    for step in steps:
        values = data.get(str(step)) or {}
        if step == Step.FACE_MATCH:
            if float(values.get("score", 1.0)) < settings.face_match_margin:
                out.append(str(step))
        elif step == Step.LIVENESS:
            if float(values.get("score", 1.0)) < settings.liveness_margin:
                out.append(str(step))
        elif step == Step.DOCUMENT_VERIFICATION:
            authenticity = float(values.get("authenticity_confidence", 1.0))
            no_read = "ocr_confidence" in values and float(values["ocr_confidence"]) <= 0.0
            if authenticity < settings.document_margin or no_read:
                out.append(str(step))
    return out


def _risk_level(score: float, has_reviews: bool) -> str:
    if score < runtime.get("risk_review_threshold"):
        return "REJECT"
    if score < runtime.get("risk_accept_threshold") or has_reviews:
        return "REVIEW"
    return "ACCEPT"


def decide(
    policy: FlowPolicy,
    checks: dict[str, str],
    internal: dict[str, Any] | None = None,
) -> Decision:
    steps = _active_steps(policy, checks)
    pending = [
        step
        for step in steps
        if checks.get(str(step), CheckStatus.PENDING)
        in (CheckStatus.PENDING, CheckStatus.RETRY)
    ]
    failed = [step for step in steps if checks.get(str(step)) == CheckStatus.FAILED]
    review = [step for step in steps if checks.get(str(step)) == CheckStatus.REVIEW]
    hard_failures = [
        step
        for step in failed
        if step in _HARD_REJECT_STEPS
        or step in policy.optional_steps
        or step not in policy.review_on_failure
    ]
    soft_failures = [step for step in failed if step not in hard_failures]

    if hard_failures:
        return Decision(
            SessionStatus.REJECTED,
            [f"{step}_FAILED" for step in hard_failures],
            completed=True,
            score=0.0,
            risk_level="REJECT",
        )

    has_reviews = bool(soft_failures or review)
    score, contributions = _compute_risk(policy, checks, internal, steps)

    if pending:
        return Decision(
            SessionStatus.IN_PROGRESS,
            [
                f"{step}_{'RETRY' if checks.get(str(step)) == CheckStatus.RETRY else 'PENDING'}"
                for step in pending
            ],
            completed=False,
            score=score,
            risk_level="PENDING",
            contributions=contributions,
        )

    if has_reviews:
        reasons = [f"{step}_REVIEW" for step in soft_failures + review]
        return Decision(
            SessionStatus.REVIEW,
            reasons,
            completed=True,
            score=score,
            risk_level="REVIEW",
            contributions=contributions,
        )

    # Every step passed its own threshold: the score is informational only.
    all_passed = all(checks.get(str(step)) == CheckStatus.PASSED for step in steps)

    if not all_passed and score < runtime.get("risk_review_threshold"):
        return Decision(
            SessionStatus.REJECTED,
            ["LOW_CONFIDENCE"],
            completed=True,
            score=score,
            risk_level="REJECT",
            contributions=contributions,
        )
    if all_passed:
        borderline = _borderline_steps(steps, internal)
        if len(borderline) >= settings.borderline_review_min:
            return Decision(
                SessionStatus.REVIEW,
                [f"BORDERLINE:{','.join(borderline)}"],
                completed=True,
                score=score,
                risk_level="REVIEW",
                contributions=contributions,
            )

    if not all_passed and score < runtime.get("risk_accept_threshold"):
        return Decision(
            SessionStatus.REVIEW,
            ["MEDIUM_CONFIDENCE"],
            completed=True,
            score=score,
            risk_level="REVIEW",
            contributions=contributions,
        )

    # High-severity fraud signals block a clean verification — they force a
    # human review instead (re-verification can be legitimate, it is never
    # silently auto-rejected either).
    fraud = (internal or {}).get("fraud", {})
    if fraud.get("level") == "HIGH":
        codes = [signal["code"] for signal in fraud.get("signals", [])]
        return Decision(
            SessionStatus.REVIEW,
            [f"FRAUD_SIGNAL:{','.join(codes)}"],
            completed=True,
            score=score,
            risk_level="REVIEW",
            contributions=contributions,
        )

    return Decision(
        SessionStatus.VERIFIED,
        [],
        completed=True,
        score=score,
        risk_level="ACCEPT",
        contributions=contributions,
    )
