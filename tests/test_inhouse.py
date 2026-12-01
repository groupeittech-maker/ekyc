from __future__ import annotations

import pytest

from app.engines.providers.inhouse import liveness_score, normalize_cosine


def test_normalize_cosine_calibration() -> None:
    # Below the reject band -> 0, above the accept band -> 1, linear in between.
    assert normalize_cosine(0.10) == 0.0
    assert normalize_cosine(0.55) == 1.0
    assert normalize_cosine(0.90) == 1.0
    mid = normalize_cosine(0.40)
    assert 0.0 < mid < 1.0


def test_liveness_score_rewards_sharp_large_faces() -> None:
    strong = liveness_score(sharpness=400.0, face_ratio=0.30, saturation_std=60.0)
    weak = liveness_score(sharpness=5.0, face_ratio=0.01, saturation_std=2.0)

    assert strong > 0.8
    assert weak < 0.2
    assert strong > weak


def test_liveness_score_is_bounded() -> None:
    assert 0.0 <= liveness_score(0.0, 0.0, 0.0) <= 1.0
    assert 0.0 <= liveness_score(1e6, 1.0, 255.0) <= 1.0


def _cv_and_models_available() -> bool:
    try:
        import cv2  # noqa: F401
    except Exception:
        return False
    from pathlib import Path

    from app.core.config import settings
    from app.engines.providers.models import model_dir

    return all(
        (model_dir() / Path(ref).name).exists()
        for ref in (settings.face_detector_model, settings.face_recognizer_model)
    )


@pytest.mark.skipif(not _cv_and_models_available(), reason="OpenCV and ONNX models not provisioned")
def test_inhouse_liveness_runs_and_reports_no_face_on_blank() -> None:
    import cv2
    import numpy as np

    from app.engines.providers.inhouse import InHouseFaceProvider

    _, buffer = cv2.imencode(".png", np.full((240, 320, 3), 127, np.uint8))
    result = InHouseFaceProvider().liveness(buffer.tobytes())

    assert result.provider == "inhouse"
    assert result.score == 0.0
    assert result.details["reason"] == "NO_FACE"


def test_liveness_face_too_close_is_a_retake_not_spoof(monkeypatch) -> None:
    np = pytest.importorskip("numpy")
    from app.engines.providers import inhouse

    class _FakeEngine:
        def decode(self, data):
            return np.zeros((1280, 720, 3), np.uint8)

        def detect_faces(self, image):
            # Face spanning 90 % of the frame width: phone held too close.
            return [np.array([36, 200, 648, 800, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0.99], np.float32)]

        def largest_face(self, image, faces):
            return faces[0], float(faces[0][2] * faces[0][3])

    monkeypatch.setattr(inhouse._CvEngine, "instance", classmethod(lambda cls: _FakeEngine()))
    provider = inhouse.InHouseFaceProvider()
    monkeypatch.setattr(provider, "_load_antispoof", lambda: pytest.fail("anti-spoof must not run"))

    result = provider.liveness(b"selfie")

    assert result.score == 0.0
    assert result.details["reason"] == "FACE_TOO_CLOSE"
    assert result.details["face_extent"] == 0.9


def test_antispoof_crop_pads_with_black_not_reflection() -> None:
    np = pytest.importorskip("numpy")
    pytest.importorskip("cv2")
    from app.engines.providers.antispoof import crop_face

    image = np.full((100, 100, 3), 200, np.uint8)
    crop = crop_face(image, np.array([0, 0, 100, 100], np.float32), expansion=1.5)

    assert crop.shape[:2] == (150, 150)
    assert crop[0, 0].tolist() == [0, 0, 0]  # overflow is black (MiniFAS reference)
    assert crop[75, 75].tolist() == [200, 200, 200]


def test_storage_keys_are_unique_per_artifact() -> None:
    from app.services.storage import build_key

    first = build_key("t1", "KYC-1", "SELFIE", "selfie.jpg")
    second = build_key("t1", "KYC-1", "SELFIE", "selfie.jpg")

    assert first != second  # recaptures must not overwrite earlier evidence
    assert first.endswith("-selfie.jpg")
    assert "/selfie/" in first
    assert ".." not in build_key("t1", "KYC-1", "SELFIE", "../../etc/passwd")


def test_mrz_lang_config_falls_back_without_model(tmp_path, monkeypatch) -> None:
    from app.core.config import settings
    from app.engines.providers import inhouse

    monkeypatch.setattr(settings, "mrz_tessdata_dir", str(tmp_path), raising=False)
    monkeypatch.setattr(inhouse, "model_dir", lambda: tmp_path / "nope")
    assert inhouse._mrz_lang_config() == ""


def test_mrz_lang_config_uses_provisioned_model(tmp_path, monkeypatch) -> None:
    from app.core.config import settings
    from app.engines.providers import inhouse

    (tmp_path / "mrz.traineddata").write_bytes(b"fake")
    monkeypatch.setattr(settings, "mrz_tessdata_dir", str(tmp_path), raising=False)
    cfg = inhouse._mrz_lang_config()
    assert cfg.startswith("-l mrz ")
    assert str(tmp_path) in cfg


def test_consensus_document_number_recovers_repeated_token() -> None:
    from app.engines.identity import _consensus_document_number

    # NIU-style number printed twice on the card, second read with an O/0 slip.
    text = "REPUBLIQUE M061234567890L ne en ... M06123456789OL"
    assert _consensus_document_number(text) in {"M061234567890L", "M06123456789OL"}


def test_consensus_document_number_ignores_single_read() -> None:
    from app.engines.identity import _consensus_document_number

    assert _consensus_document_number("REPUBLIQUE M061234567890L ne en") is None


def test_consensus_document_number_rejects_short_tokens() -> None:
    from app.engines.identity import _consensus_document_number

    assert _consensus_document_number("123456 123456 123456") is None


class _FakeProvider:
    name = "fake"

    def __init__(self, results):
        self._results = list(results)

    def extract(self, image, document_type):
        return self._results.pop(0)


def test_niu_noise_mrz_is_discarded_for_consensus_path() -> None:
    """A « MRZ » parsed from a NIU card with zero valid check digits is OCR
    noise: it must not make the document look forged (AUTHENTICITY_LOW)."""
    from app.engines.identity import _extract
    from app.engines.providers.base import OcrResult

    noise = OcrResult(
        fields={"mrz_format": "TD3", "checks_score": 0.0, "checks_passed": False},
        raw_text="M061234567890L ... M061234567890L",
        confidence=0.4,
        provider="fake",
    )
    verso = OcrResult(fields={}, raw_text="", provider="fake")
    ocr = _extract([b"r", b"v"], _FakeProvider([noise, verso]), "NIU")
    assert ocr.fields["mrz_side"] == -1
    assert "mrz_format" not in ocr.fields
    assert ocr.fields.get("number_source") == "viz_consensus"


def test_passport_zero_check_mrz_is_kept() -> None:
    """For a document that DOES carry an MRZ, a zero-check read stays a
    signal (recapture requested) — the NIU exemption must not leak."""
    from app.engines.identity import _extract
    from app.engines.providers.base import OcrResult

    bad = OcrResult(
        fields={"mrz_format": "TD3", "checks_score": 0.0, "checks_passed": False},
        raw_text="",
        confidence=0.4,
        provider="fake",
    )
    ocr = _extract([b"r"], _FakeProvider([bad]), "PASSPORT")
    assert ocr.fields["mrz_side"] == 0
    assert ocr.fields["mrz_format"] == "TD3"


def test_niu_partially_corrected_noise_mrz_is_discarded() -> None:
    """Production case: noise « TD3 » on a NIU card with one check digit
    corrected by chance (score 0.175) must still be dropped."""
    from app.engines.identity import _extract
    from app.engines.providers.base import OcrResult

    noise = OcrResult(
        fields={"mrz_format": "TD3", "checks_score": 0.175, "checks_passed": False},
        raw_text="",
        confidence=0.4,
        provider="fake",
    )
    verso = OcrResult(fields={}, raw_text="", provider="fake")
    ocr = _extract([b"r", b"v"], _FakeProvider([noise, verso]), "NIU")
    assert ocr.fields["mrz_side"] == -1
    assert "mrz_format" not in ocr.fields


def test_liveness_averages_antispoof_over_crop_scales(monkeypatch) -> None:
    """One crop scale is noise (0.025 vs 0.96 measured on the same selfie):
    the anti-spoof score is the mean over every configured scale."""
    np = pytest.importorskip("numpy")
    from app.core.config import settings
    from app.engines.providers import inhouse

    class _FakeEngine:
        def decode(self, data):
            return np.zeros((1280, 720, 3), np.uint8)

        def detect_faces(self, image):
            return [np.array([210, 400, 300, 400, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0.99], np.float32)]

        def largest_face(self, image, faces):
            return faces[0], float(faces[0][2] * faces[0][3])

        def sharpness(self, image):
            return 500.0

        def saturation_std(self, image):
            return 40.0

    seen = []

    class _FakeAntispoof:
        def predict(self, crop):
            seen.append(crop.shape[0])
            return {"real_score": {600: 0.025, 800: 0.962, 1080: 0.219}[crop.shape[0]]}

    monkeypatch.setattr(inhouse._CvEngine, "instance", classmethod(lambda cls: _FakeEngine()))
    monkeypatch.setattr(settings, "antispoof_crop_scales", (1.5, 2.0, 2.7))
    provider = inhouse.InHouseFaceProvider()
    monkeypatch.setattr(provider, "_load_antispoof", lambda: _FakeAntispoof())

    result = provider.liveness(b"selfie")

    assert sorted(seen) == [600, 800, 1080]
    assert result.details["antispoof_score"] == round((0.025 + 0.962 + 0.219) / 3, 4)
    assert set(result.details["antispoof_scales"]) == {"1.5", "2.0", "2.7"}
