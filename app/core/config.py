from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_prefix="EKYC_", extra="ignore")

    environment: str = "development"
    base_url: str = "http://localhost:8000"

    database_url: str = "sqlite:///./ekyc.db"
    redis_url: str = "redis://localhost:6379/0"
    celery_always_eager: bool = True
    # Reconciliation sweep: a non-terminal session untouched for this long is
    # considered stuck (lost task) and its pending work is requeued.
    stuck_session_minutes: int = 15

    admin_api_key: str = "change-me-admin-key"
    jwt_secret: str = "change-me-jwt-secret"
    access_token_ttl_seconds: int = 3600
    session_ttl_seconds: int = 1800

    storage_backend: str = "local"  # local | s3
    storage_root: str = "./var/storage"
    s3_bucket: str = ""
    s3_endpoint_url: str = ""
    s3_region: str = "eu-west-1"

    # Data vault: at-rest envelope encryption (AES-256-GCM) for every artifact.
    # DEKs are derived per tenant from a master KEK held outside the data.
    # Enable in production; legacy plaintext blobs stay readable either way.
    storage_encryption: bool = False
    kek: str = ""  # 32-byte key, hex or base64 — inject from KMS/secrets in prod
    kek_path: str = "./var/keys/kek.hex"  # dev fallback: auto-generated file
    kek_version: int = 1  # bump to rotate DEKs; old blobs stay decryptable
    kms_backend: str = "local"  # local | (aws-kms/vault: implement KeyProvider)

    # Regulatory orchestrator: jurisdiction rules and vault topology.
    default_jurisdiction: str = "GLOBAL"
    # Extra vaults beyond "default", JSON object:
    # {"vps-abidjan": {"backend": "local", "root": "/srv/ci/storage"},
    #  "s3-eu": {"backend": "s3", "bucket": "ekyc-eu",
    #            "endpoint_url": "https://s3.eu-west-1.amazonaws.com", "region": "eu-west-1"}}
    vaults_json: str = ""
    # Extra/overriding jurisdiction rules, JSON object (see orchestrator.py).
    jurisdictions_json: str = ""

    # Trust services: named external TSA providers, JSON object:
    # {"digisign": {"endpoint": "https://tsa.example.com", "timeout_s": 10,
    #               "qualified": true, "auth_header": "Bearer …",
    #               "trusted_ca_path": "/srv/ekyc/tsa-ca.pem"}}
    # A jurisdiction's tsa_policy may then name a provider ("digisign") or use
    # the generic "qualified" (first qualified provider) / "internal" modes.
    tsas_json: str = ""

    ocr_provider: str = "stub"  # stub | tesseract | inhouse
    face_provider: str = "stub"  # stub | inhouse
    otp_provider: str = "log"  # log | http
    otp_http_url: str = ""
    otp_http_auth_header: str = ""  # optional Authorization value for the OTP gateway
    # oauth-sms sender (e.g. 1smsafrica): client_credentials token + JSON body
    otp_oauth_token_url: str = ""
    otp_oauth_client_id: str = ""
    otp_oauth_client_secret: str = ""
    otp_sms_sender_id: str = "TRUSDY"
    otp_message_template: str = "Votre code de verification est {code}."
    # JSON template of the send body; placeholders: {destination}
    # {destination_digits} {message} {code} {sender} {channel}.
    # Empty = {"channel","destination","code"} default.
    otp_http_body_template: str = ""
    # Gateways returning HTTP 200 on failure: JSON field/value meaning "error"
    # (e.g. 1smsafrica: {"status": "error"}). Empty field disables the check.
    otp_http_error_field: str = "status"
    otp_http_error_value: str = "error"
    # EMAIL channel delivery — separate provider because SMS gateways cannot
    # send e-mail. Empty = EMAIL sends are refused (503), never routed to the
    # SMS gateway with a malformed destination.
    otp_email_provider: str = ""  # smtp
    smtp_host: str = ""
    smtp_port: int = 465
    smtp_security: str = "ssl"  # ssl | starttls | none
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from_email: str = ""
    smtp_from_name: str = "Trusdy"
    otp_email_subject: str = "Votre code de verification"
    otp_length: int = 6
    otp_ttl_seconds: int = 300
    otp_max_attempts: int = 5
    # OTP send limits (shared across workers via the Redis rate limiter).
    otp_send_cooldown_seconds: int = 60  # min delay between two sends per session
    otp_send_window_seconds: int = 3600  # window for per-session/per-destination caps
    otp_max_sends_per_session: int = 5
    otp_max_sends_per_destination: int = 10  # survives session re-creation

    # In-house biometric / OCR module (self-hosted, no third-party SaaS).
    # ONNX models run locally; see scripts/fetch_models.py to provision them.
    biometrics_model_dir: str = "./var/models"
    # Path to the approved model manifest (JSON: name -> sha256/source/version).
    # Empty = the packaged manifest shipped with the app (models_manifest.json).
    manifest_path: str = ""
    # Relative paths within the OpenCV Zoo model tree (git-lfs backed).
    # OCR-B MRZ traineddata directory override (mrz.traineddata inside).
    # Empty -> <biometrics_model_dir>/tessdata, provisioned by
    # scripts/fetch_mrz_tessdata; absent -> generic eng data.
    mrz_tessdata_dir: str = ""
    face_detector_model: str = "face_detection_yunet/face_detection_yunet_2023mar.onnx"
    face_recognizer_model: str = "face_recognition_sface/face_recognition_sface_2021dec.onnx"
    # media.githubusercontent serves the actual LFS blobs (raw returns pointers).
    face_model_base_url: str = (
        "https://media.githubusercontent.com/media/opencv/opencv_zoo/main/models"
    )
    # GPU: auto-detection. When true, ONNX models use the best execution
    # provider available (CUDA > CPU); when false, force CPU. No GPU host?
    # Leave it on — the code silently falls back to CPU.
    gpu_enabled: bool = True
    # Anti-spoofing / liveness model.
    antispoof_model: str = "antispoof_quantized.onnx"
    # Logit-difference threshold for the raw MiniFAS output (0.0 = real > spoof).
    antispoof_threshold: float = 0.0
    # Crop expansions averaged by the anti-spoof model (see inhouse.liveness).
    antispoof_crop_scales: tuple[float, ...] = (1.5, 2.0, 2.7)
    # Retry budget spent on a GOOD-quality capture (heuristic at or above
    # this) while the anti-spoof model still doubts: human review instead of
    # a hard rejection — a model doubt alone must never lock a person out.
    liveness_review_min_quality: float = 0.8
    # Active liveness (random head-movement challenge, engines/active_liveness).
    # Thresholds are relative to the person's own frontal baseline frame; the
    # measured values are stored with each result for recalibration.
    active_liveness_turn_min: float = 0.22  # |yaw| shift, in inter-eye distances
    active_liveness_pitch_min: float = 0.10  # nose depth shift between eyes and mouth
    # DOWN is deliberately easier than UP: the baseline pose is captured phone-in-hand,
    # chin already tilted toward the screen, so little downward range remains.
    active_liveness_pitch_down_min: float = 0.05
    active_liveness_closer_min: float = 0.18  # face width growth (+18 %)
    # Same person from the first to the last frontal frame (SFace cosine):
    # a face swapped mid-challenge is fraud evidence.
    active_liveness_min_self_cosine: float = 0.45
    active_liveness_challenge_ttl_seconds: int = 180
    active_liveness_max_frames: int = 48
    active_liveness_max_frame_bytes: int = 1_000_000
    # SFace cosine similarity calibration -> normalized [0,1] match score.
    face_match_cos_reject: float = 0.25
    face_match_cos_accept: float = 0.55
    # Passive liveness heuristics.
    liveness_min_sharpness: float = 60.0
    liveness_min_face_ratio: float = 0.06
    # Face wider/taller than this fraction of the frame = held too close:
    # the 1.5x anti-spoof crop then overflows the image and MiniFAS scores
    # genuine users as spoof (field data: every such capture was rejected).
    # Ask for a retake at arm's length instead of running anti-spoof.
    liveness_max_face_extent: float = 0.80

    signing_backend: str = "local"  # local | (kms/hsm: implement Signer interface)
    signing_key_path: str = "./var/keys/signing_key.pem"
    signing_cert_path: str = ""
    # When no certificate is provisioned, auto-generate a self-signed one for
    # development so evidence carries a certificate fingerprint. Disable in prod.
    signing_dev_self_signed_cert: bool = True
    tsa_url: str = ""  # RFC 3161 Timestamp Authority; empty -> local soft timestamp
    tsa_qualified_certificates: bool = False  # only final KYC certificate uses paid TSA

    # Normalized-score pass bar for face matching. The score maps the SFace
    # cosine similarity through face_match_cos_reject/accept; 0.37 corresponds
    # to cosine ≈ 0.36 — the OpenCV Zoo same-person reference. The former 0.80
    # (cosine ≈ 0.49) rejected genuine users en masse: document portraits are
    # small, compressed and often years old, so genuine pairs typically score
    # 0.35–0.48. Impersonation stays blocked — different-person cosines sit
    # below 0.25 — and liveness/anti-spoof gates the capture upstream.
    face_match_threshold: float = 0.37
    liveness_threshold: float = 0.70
    document_review_threshold: float = 0.60
    # « Passed, but only just » margins. A session where every step passed
    # is verified outright, unless >= borderline_review_min steps sit below
    # these margins — cumulated near-threshold results go to human review.
    # Starting values, to be tuned on field data.
    face_match_margin: float = 0.45
    liveness_margin: float = 0.80
    document_margin: float = 0.70
    borderline_review_min: int = 2
    # Bounded recapture: quality-related failures return RETRY while the user
    # still has attempts left; afterwards the check escalates (REVIEW/FAILED).
    document_max_attempts: int = 3
    selfie_max_attempts: int = 3
    # Consent policy version accepted by the platform (sent back in /context;
    # a client-asserted mismatch is refused — the proof must name a real version).
    consent_policy_version: str = "v1"
    # Cross-device handoff (continue on phone via QR code): TTL of the
    # one-time transfer code.
    transfer_ttl_seconds: int = 120
    # eMRTD passive authentication: directory of CSCA master-list certificates
    # (PEM or DER) used to chain Document Signer certificates. Empty dir/absent
    # CSCA => NFC verdict INDETERMINATE, never "forged".
    csca_dir: str = "./var/keys/csca"
    # CRL store (per-issuer revocation lists). Empty → <csca_dir>/crls.
    # Absence or staleness of a CRL is never treated as revocation proof.
    crl_dir: str = ""
    crl_staleness_days: int = 45
    # JSON list of CRL source URLs (e.g. national PKD endpoints).
    crl_sources: str = "[]"
    # Donated calibration samples (opt-in `donate_samples` at consent).
    # The donation checkbox is only OFFERED in pilot mode — it never
    # appears silently on a normal production journey.
    dataset_donation_dir: str = "./var/dataset_donation"
    pilot_donation_offered: bool = False
    # Optional JSON list of extra LDIF URLs for scripts/fetch_csca
    csca_sources: str = "[]"

    # National-instance gating (Trusdy split: Central ↔ National contract).
    # Path to the country profile JSON; when set in production, the instance
    # refuses to boot unless its activation flags carry a valid Ed25519
    # attestation signed by Trusdy Central (see app/core/country_profile.py).
    country_profile: str = ""
    # When true, production MUST run under an attested country profile —
    # removing EKYC_COUNTRY_PROFILE alone then cannot disarm the gate.
    require_country_profile: bool = False
    # Central's public key: PEM or 32-byte Ed25519 (hex or base64).
    central_public_key: str = ""

    # National → Central heartbeat client (contract v1). Empty = disabled
    # (autonomy rule: the instance works standalone without a centre).
    central_url: str = ""
    instance_id: str = ""
    # Ed25519 private key of this instance — generated on enrollment.
    instance_key_path: str = ""
    heartbeat_interval_seconds: float = 300.0
    # Signed-manifest sync (Central → national config overlay).
    manifest_sync_interval_seconds: float = 300.0
    overrides_path: str = "./var/overrides.json"

    # Risk engine: overall confidence score (0-100) computed from per-step
    # weighted confidences. ACCEPT >= accept, REVIEW >= review, else REJECT.
    risk_accept_threshold: float = 80.0
    risk_review_threshold: float = 50.0

    webhook_timeout_seconds: float = 10.0
    webhook_max_attempts: int = 5


@lru_cache
def get_settings() -> Settings:
    return Settings()


class InsecureConfigError(RuntimeError):
    """Raised at boot when production runs with development-grade secrets."""


# Known development values — a length check alone is not proof of quality:
# these exact strings are refused outright wherever they appear.
_FORBIDDEN_SECRET_VALUES = {
    "",
    "change-me-admin-key",
    "change-me-jwt-secret",
    "test-admin-key",
    "test-jwt-secret",
    "secret",
    "changeme",
    "admin",
    "password",
}

_DEV_ONLY_PROVIDERS = {"stub", "log"}


def _weak_secret(value: str | None) -> str | None:
    """Returns a violation label or None — never the secret itself."""
    if value is None or value.strip() == "":
        return "missing or empty"
    if value.strip() in _FORBIDDEN_SECRET_VALUES:
        return "a known development/default value"
    if len(value) < 32:
        return "shorter than 32 characters"
    return None


def validate_production_settings(cfg: Settings | None = None) -> None:
    """Fail-fast boot validation — production must not run on dev secrets.

    Violations are reported by *label* only: secret values never appear in
    the exception, in logs or in responses.
    """
    cfg = cfg or settings
    if cfg.environment != "production":
        return

    violations: list[str] = []
    for field in ("admin_api_key", "jwt_secret"):
        reason = _weak_secret(getattr(cfg, field))
        if reason:
            violations.append(f"EKYC_{field.upper()}: {reason}")
    if cfg.signing_dev_self_signed_cert:
        violations.append(
            "EKYC_SIGNING_DEV_SELF_SIGNED_CERT: development certificate "
            "cannot be used in production"
        )
    for field in ("ocr_provider", "face_provider", "otp_provider"):
        if getattr(cfg, field) in _DEV_ONLY_PROVIDERS:
            violations.append(
                f"EKYC_{field.upper()}: '{getattr(cfg, field)}' provider " "is development-only"
            )
    if cfg.storage_encryption and not cfg.kek:
        violations.append("EKYC_KEK: required when storage encryption is enabled")

    if violations:
        raise InsecureConfigError(
            "Refusing to start in production: " + "; ".join(violations)
        )

    # National-instance activation gate — a country profile without a valid
    # Central attestation refuses to run in production (fail-closed).
    if cfg.require_country_profile and not cfg.country_profile:
        raise InsecureConfigError(
            "EKYC_COUNTRY_PROFILE is required for this deployment "
            "(EKYC_REQUIRE_COUNTRY_PROFILE=true)"
        )
    if cfg.country_profile:
        from app.core.country_profile import enforce_country_profile

        enforce_country_profile()


settings = get_settings()
