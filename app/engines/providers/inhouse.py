"""In-house biometric and OCR providers — self-hosted, no third-party SaaS.

Face detection and recognition run locally through OpenCV's ONNX runtime
(YuNet detector + SFace recognizer). Liveness is a passive, explainable
heuristic combining sharpness, face size and colour richness; an ONNX
anti-spoofing model can be layered on the same interface later.

GPU note: ``cv2.FaceDetectorYN`` / ``cv2.FaceRecognizerSF`` do not expose a
backend selector, so they always run on CPU unless OpenCV is rebuilt with
CUDA DNN support. Both models are small (YuNet ~230 KB, SFace ~37 MB) and
stay fast on CPU; the GPU payoff goes through ONNX Runtime providers
(anti-spoofing today — see ``providers/runtime.py`` for auto-detection).

The heavy dependencies (``opencv-python-headless``, ``numpy``) are optional and
only imported when this provider is selected, so the default stub build stays
lightweight.
"""

from __future__ import annotations

import io
import logging
from typing import Any

from app.core.config import settings
from app.engines.providers import antispoof as _antispoof
from app.engines.providers.base import (
    DocumentAuthenticityResult,
    FaceProvider,
    FaceResult,
    OcrProvider,
    OcrResult,
)
from app.engines.providers.models import model_dir, model_path
from app.engines.providers.mrz import find_mrz, parse_mrz

logger = logging.getLogger(__name__)


# --------------------------------------------------------------------------- #
# Pure scoring helpers (no OpenCV) — unit-testable in isolation.
# --------------------------------------------------------------------------- #
def _clamp(value: float, low: float = 0.0, high: float = 1.0) -> float:
    return max(low, min(high, value))


def normalize_cosine(cosine: float) -> float:
    """Map an SFace cosine similarity to a calibrated [0,1] match score."""
    reject = settings.face_match_cos_reject
    accept = settings.face_match_cos_accept
    if accept <= reject:
        return _clamp(cosine)
    return round(_clamp((cosine - reject) / (accept - reject)), 4)


def liveness_score(sharpness: float, face_ratio: float, saturation_std: float) -> float:
    """Combine passive signals into a [0,1] liveness confidence.

    * ``sharpness``  — variance of the Laplacian (blurry captures score low).
    * ``face_ratio`` — face area / image area (tiny faces are suspicious).
    * ``saturation_std`` — colour spread (flat greyscale printouts score low).
    """
    sharp = _clamp(sharpness / max(settings.liveness_min_sharpness * 2.5, 1.0))
    size = _clamp(face_ratio / max(settings.liveness_min_face_ratio * 2.0, 1e-6))
    colour = _clamp(saturation_std / 45.0)
    # Sharpness and a real face dominate; colour is a lighter anti-print signal.
    return round(_clamp(0.5 * sharp + 0.35 * size + 0.15 * colour), 4)


def _mrz_lang_config() -> str:
    """Use the OCR-B MRZ traineddata when provisioned, else generic eng.

    MRZ glyphs are printed in the ICAO OCR-B font; the purpose-trained
    ``mrz.traineddata`` reads them far more reliably than the generic
    language data (field-measured). The file is checked at call time so a
    missing model simply falls back to the default reader.
    """
    from pathlib import Path

    candidates = []
    if settings.mrz_tessdata_dir:
        candidates.append(Path(settings.mrz_tessdata_dir))
    candidates.append(model_dir() / "tessdata")
    for base in candidates:
        if (base / "mrz.traineddata").exists():
            return f"-l mrz --tessdata-dir {base}"
    return ""


# --------------------------------------------------------------------------- #
# OpenCV-backed engine, loaded lazily and cached.
# --------------------------------------------------------------------------- #
class _CvEngine:
    _instance: _CvEngine | None = None

    def __init__(self) -> None:
        import cv2  # noqa: F401  (validate availability early)

        self.cv2 = cv2
        self._detector = None
        self._recognizer = None

    @classmethod
    def instance(cls) -> _CvEngine:
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    def detector(self):
        if self._detector is None:
            path = model_path(settings.face_detector_model, download=True)
            self._detector = self.cv2.FaceDetectorYN.create(
                str(path), "", (320, 320), 0.7, 0.3, 5000
            )
        return self._detector

    def recognizer(self):
        if self._recognizer is None:
            path = model_path(settings.face_recognizer_model, download=True)
            self._recognizer = self.cv2.FaceRecognizerSF.create(str(path), "")
        return self._recognizer

    def decode(self, data: bytes):
        import numpy as np

        image = self.cv2.imdecode(np.frombuffer(data, np.uint8), self.cv2.IMREAD_COLOR)
        if image is None:
            raise ValueError("Unreadable image payload")
        return image

    # YuNet reliably finds faces that fill most of the frame only below this
    # long-side size — a phone front camera selfie (1280+) with a close face
    # otherwise returns zero detections and the capture is wrongly rejected.
    _DETECT_LONG_SIDE = 640

    def detect_faces(self, image):
        h, w = image.shape[:2]
        detector = self.detector()
        long_side = max(h, w)
        probes = [self._DETECT_LONG_SIDE / long_side] if long_side > self._DETECT_LONG_SIDE else []
        probes.append(1.0)  # native last: keeps small faces in large frames
        for scale in probes:
            frame = (
                image
                if scale == 1.0
                else self.cv2.resize(image, None, fx=scale, fy=scale)
            )
            fh, fw = frame.shape[:2]
            detector.setInputSize((fw, fh))
            _, faces = detector.detect(frame)
            if faces is None or len(faces) == 0:
                continue
            if scale != 1.0:
                # Columns 0..13 are box + landmark coordinates (col 14 is the score).
                faces = faces.copy()
                faces[:, :14] /= scale
            return list(faces)
        return []

    def largest_face(self, image, faces):
        best = None
        best_area = 0.0
        for face in faces:
            area = float(face[2]) * float(face[3])
            if area > best_area:
                best_area, best = area, face
        return best, best_area

    def sharpness(self, image) -> float:
        gray = self.cv2.cvtColor(image, self.cv2.COLOR_BGR2GRAY)
        return float(self.cv2.Laplacian(gray, self.cv2.CV_64F).var())

    def saturation_std(self, image) -> float:
        hsv = self.cv2.cvtColor(image, self.cv2.COLOR_BGR2HSV)
        return float(hsv[:, :, 1].std())

    def embedding(self, image, face):
        recognizer = self.recognizer()
        aligned = recognizer.alignCrop(image, face)
        return recognizer.feature(aligned)

    def cosine(self, feat_a, feat_b) -> float:
        recognizer = self.recognizer()
        return float(recognizer.match(feat_a, feat_b, self.cv2.FaceRecognizerSF_FR_COSINE))

    def detect_faces_any_orientation(self, image):
        """Detect faces, retrying on rotated frames when upright finds none.

        Users photograph landscape documents (passports) in portrait and
        vice-versa — YuNet only sees upright faces, so a sideways capture
        reads as NO_FACE even though a perfectly usable portrait is present.
        Returns ``(frame, faces)``: the frame in which detection succeeded
        (possibly a rotated copy) and faces valid in that frame's coordinates.
        """
        faces = self.detect_faces(image)
        if len(faces) > 0:
            return image, faces
        for code in (
            self.cv2.ROTATE_90_CLOCKWISE,
            self.cv2.ROTATE_90_COUNTERCLOCKWISE,
            self.cv2.ROTATE_180,
        ):
            rotated = self.cv2.rotate(image, code)
            faces = self.detect_faces(rotated)
            if len(faces) > 0:
                return rotated, faces
        return image, []


class InHouseFaceProvider(FaceProvider):
    name = "inhouse"

    def __init__(self) -> None:
        self._antispoof = None
        self._antispoof_failed = False

    def _load_antispoof(self):
        """Fail-closed: without the anti-spoofing model, a sharp printed photo
        can defeat the heuristic — in production the provider must not silently
        degrade; the task fails permanently and the check goes to REVIEW."""
        if self._antispoof is not None or self._antispoof_failed:
            return self._antispoof
        try:
            self._antispoof = _antispoof.AntiSpoofProvider()
        except Exception:
            self._antispoof_failed = True
            if settings.environment == "production":
                logger.exception("anti-spoofing model unavailable — refusing heuristic liveness")
                raise
            logger.warning("anti-spoofing model unavailable — heuristic liveness only (dev)")
        return self._antispoof

    def liveness(self, selfie: bytes) -> FaceResult:
        engine = _CvEngine.instance()
        image = engine.decode(selfie)
        faces = engine.detect_faces(image)
        if len(faces) == 0:
            return FaceResult(score=0.0, provider=self.name, details={"reason": "NO_FACE"})
        best_face, area = engine.largest_face(image, faces)
        h, w = image.shape[:2]
        face_ratio = area / float(w * h)
        face_extent = max(float(best_face[2]) / w, float(best_face[3]) / h)
        if face_extent >= settings.liveness_max_face_extent:
            # Too close: a quality retake, not a spoof verdict.
            return FaceResult(
                score=0.0,
                provider=self.name,
                details={"reason": "FACE_TOO_CLOSE", "face_extent": round(face_extent, 4)},
            )
        sharpness = engine.sharpness(image)
        saturation = engine.saturation_std(image)
        heuristic = liveness_score(sharpness, face_ratio, saturation)

        antispoof = self._load_antispoof()
        if antispoof is not None:
            # Averaged over several crop scales: field-measured on production
            # selfies, the SAME image scored 0.025 at one scale and 0.96 at
            # the next — a single crop is a coin toss, not a measurement.
            per_scale = {
                str(exp): antispoof.predict(_antispoof.crop_face(image, best_face, expansion=exp))[
                    "real_score"
                ]
                for exp in settings.antispoof_crop_scales
            }
            real_score = sum(per_scale.values()) / len(per_scale)
            prediction = {"real_score": real_score}
            # Anti-spoofing dominates, but image-quality heuristics keep a small voice.
            score = round(0.85 * prediction["real_score"] + 0.15 * heuristic, 4)
            details = {
                "faces": int(len(faces)),
                "sharpness": round(sharpness, 2),
                "face_ratio": round(face_ratio, 4),
                "saturation_std": round(saturation, 2),
                "antispoof_score": round(prediction["real_score"], 4),
                "antispoof_scales": {k: round(v, 4) for k, v in per_scale.items()},
                "heuristic": round(heuristic, 4),
            }
        else:
            score = heuristic
            details = {
                "faces": int(len(faces)),
                "sharpness": round(sharpness, 2),
                "face_ratio": round(face_ratio, 4),
                "saturation_std": round(saturation, 2),
                "antispoof": "unavailable",
            }

        return FaceResult(score=score, provider=self.name, details=details)

    def active_liveness(
        self,
        baseline: bytes,
        final: bytes,
        steps: list[str],
        frames: list[tuple[int, bytes]],
    ) -> FaceResult:
        """Random head-movement challenge (engines/active_liveness).

        Passed -> strong liveness evidence, whatever the passive model says
        (kept in the details for audit). Not completed -> the passive verdict
        on the frontal frame applies, so the person is never worse off than
        before. A different face between the first and last frontal frames is
        fraud evidence (FACE_CHANGED).
        """
        from app.engines import active_liveness as al

        passive = self.liveness(baseline)
        if passive.details.get("reason"):
            return passive  # no usable frontal face: a quality retake
        engine = _CvEngine.instance()
        base_img = engine.decode(baseline)
        base_face, _ = engine.largest_face(base_img, engine.detect_faces(base_img))
        base_pose = al.pose_from_face(base_face, base_img.shape[1])

        active: dict[str, Any] = {"steps_requested": list(steps), "frames_received": len(frames)}
        try:
            final_img = engine.decode(final)
            final_faces = engine.detect_faces(final_img)
        except ValueError:
            final_faces = []
        if base_pose is None or len(final_faces) == 0:
            active["incomplete"] = "NO_FINAL_FACE" if base_pose is not None else "NO_LANDMARKS"
            return FaceResult(
                score=passive.score,
                provider=self.name,
                details={**passive.details, "active_passed": False, "active": active},
            )
        final_face, _ = engine.largest_face(final_img, final_faces)
        self_cosine = engine.cosine(
            engine.embedding(base_img, base_face), engine.embedding(final_img, final_face)
        )
        active["self_cosine"] = round(self_cosine, 4)
        if self_cosine < settings.active_liveness_min_self_cosine:
            return FaceResult(
                score=0.0,
                provider=self.name,
                details={**passive.details, "reason": "FACE_CHANGED", "active_passed": False, "active": active},
            )

        poses_by_step: dict[int, list] = {}
        unreadable = 0
        for index, data in frames:
            try:
                image = engine.decode(data)
            except ValueError:
                unreadable += 1
                continue
            faces = engine.detect_faces(image)
            if len(faces) == 0:
                continue
            face, _ = engine.largest_face(image, faces)
            pose = al.pose_from_face(face, image.shape[1])
            if pose is not None:
                poses_by_step.setdefault(index, []).append(pose)
        verdict = al.evaluate(steps, base_pose, poses_by_step)
        active.update(
            {
                "baseline_pose": base_pose.as_dict(),
                "unreadable_frames": unreadable,
                "steps": verdict["steps"],
            }
        )
        if verdict["passed"]:
            return FaceResult(
                score=round(0.75 + 0.25 * passive.score, 4),
                provider=self.name,
                details={**passive.details, "active_passed": True, "active": active},
            )
        return FaceResult(
            score=passive.score,
            provider=self.name,
            details={**passive.details, "active_passed": False, "active": active},
        )

    def match(self, selfie: bytes, document_image: bytes) -> FaceResult:
        engine = _CvEngine.instance()
        selfie_img = engine.decode(selfie)
        doc_img = engine.decode(document_image)

        selfie_img, selfie_faces = engine.detect_faces_any_orientation(selfie_img)
        doc_img, doc_faces = engine.detect_faces_any_orientation(doc_img)
        if len(selfie_faces) == 0 or len(doc_faces) == 0:
            reason = "NO_FACE_IN_SELFIE" if len(selfie_faces) == 0 else "NO_FACE_IN_DOCUMENT"
            return FaceResult(score=0.0, provider=self.name, details={"reason": reason})

        selfie_face, _ = engine.largest_face(selfie_img, selfie_faces)
        doc_face, _ = engine.largest_face(doc_img, doc_faces)
        cosine = engine.cosine(
            engine.embedding(selfie_img, selfie_face),
            engine.embedding(doc_img, doc_face),
        )
        return FaceResult(
            score=normalize_cosine(cosine),
            provider=self.name,
            details={"cosine": round(cosine, 4)},
        )


class InHouseOcrProvider(OcrProvider):
    """OCR via Tesseract with OpenCV preprocessing and real authenticity signals."""

    name = "inhouse"

    def _preprocess(self, image: bytes):
        engine = _CvEngine.instance()
        img = engine.decode(image)
        gray = engine.cv2.cvtColor(img, engine.cv2.COLOR_BGR2GRAY)
        return img, gray

    @staticmethod
    def _preprocess_for_mrz(gray):
        """Enhance a grayscale image for TD3 MRZ reading."""
        engine = _CvEngine.instance()
        # Scale to a comfortable OCR width without distorting the MRZ too much.
        scale = 1300 / max(gray.shape[1], 1)
        if scale < 0.5 or scale > 2.0:
            new_size = (int(gray.shape[1] * scale), int(gray.shape[0] * scale))
            gray = engine.cv2.resize(gray, new_size, interpolation=engine.cv2.INTER_CUBIC)
        clahe = engine.cv2.createCLAHE(clipLimit=2.0, tileGridSize=(8, 8))
        enhanced = clahe.apply(gray)
        # Otsu gives a clean binary; we also return the enhanced gray as fallback.
        _, binary = engine.cv2.threshold(
            enhanced, 0, 255, engine.cv2.THRESH_BINARY + engine.cv2.THRESH_OTSU
        )
        return binary, enhanced

    def _read_mrz(self, image: bytes):
        import pytesseract
        from PIL import Image

        engine = _CvEngine.instance()
        img = engine.decode(image)

        # Constrain Tesseract to the MRZ character set and line layout.
        whitelist = "-c tessedit_char_whitelist=" "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789<"
        # OCR-B MRZ model when provisioned (scripts/fetch_mrz_tessdata),
        # generic eng otherwise.
        lang_cfg = _mrz_lang_config()

        def _quality(mrz) -> tuple[float, bool]:
            fields = parse_mrz(mrz)
            return (
                float(fields.get("checks_score", 0.0)),
                bool(fields.get("checks_lenient", fields.get("checks_passed", False))),
            )

        def _attempt(gray) -> tuple[object, list[str]]:
            binary, enhanced = self._preprocess_for_mrz(gray)
            # Laminated-card glare and phone-camera compression defeat any single
            # preprocessing — a genuine document was wrongly declared unreadable.
            # Try several (variant, layout) combinations; keep the read whose
            # check digits score best (the first MRZ found is often a noisy one)
            # and stop early once every check validates.
            variants = [binary, enhanced]
            try:
                # Adaptive threshold copes with uneven lighting/shadows where
                # Otsu's global level fails; inverted captures white-on-dark reads.
                adaptive = engine.cv2.adaptiveThreshold(
                    enhanced, 255, engine.cv2.ADAPTIVE_THRESH_GAUSSIAN_C,
                    engine.cv2.THRESH_BINARY, 31, 10,
                )
                variants.append(adaptive)
            except Exception:
                pass
            variants.append(gray)

            texts: list[str] = []
            best, best_score = None, -1.0
            for variant in variants:
                for psm in (6, 4):
                    config = f"{lang_cfg} --psm {psm} {whitelist}".strip()
                    try:
                        text = pytesseract.image_to_string(
                            Image.fromarray(variant), config=config
                        )
                    except Exception:
                        continue
                    texts.append(text)
                    mrz = find_mrz(text)
                    if not mrz:
                        continue
                    score, lenient = _quality(mrz)
                    if lenient:
                        return mrz, texts
                    if score > best_score:
                        best, best_score = mrz, score
            return best, texts

        def _mrz_band(gray):
            """Bottom of the document, upscaled: MRZ glyphs at full-page scale
            are too small for Tesseract — reading the band alone at a larger
            size fixed reads whose check digits all failed (field data)."""
            h = gray.shape[0]
            band = gray[int(h * 0.62) :, :]
            scale = 2000 / max(band.shape[1], 1)
            return engine.cv2.resize(
                band, None, fx=scale, fy=scale, interpolation=engine.cv2.INTER_CUBIC
            )

        def _best_upright(gray) -> tuple[object, list[str]]:
            """MRZ band first, then the full frame; keep the better read."""
            found: list[object] = []
            texts: list[str] = []
            for frame in (_mrz_band(gray), gray):
                mrz, more = _attempt(frame)
                texts.extend(more)
                if mrz is None:
                    continue
                if _quality(mrz)[1]:
                    return mrz, texts
                found.append(mrz)
            if not found:
                return None, texts
            return max(found, key=lambda m: _quality(m)[0]), texts

        texts: list[str] = []
        gray = engine.cv2.cvtColor(img, engine.cv2.COLOR_BGR2GRAY)
        mrz, texts = _best_upright(gray)
        if mrz:
            return mrz, "\n".join(t for t in texts if t)

        # Documents are often photographed sideways (landscape passport in a
        # portrait frame): MRZ lines run vertically and Tesseract never reads
        # them. Only retry rotations when the upright pass found nothing —
        # the extra cost is confined to the failure path.
        for code in (
            engine.cv2.ROTATE_90_CLOCKWISE,
            engine.cv2.ROTATE_90_COUNTERCLOCKWISE,
            engine.cv2.ROTATE_180,
        ):
            rotated_gray = engine.cv2.rotate(gray, code)
            mrz, more_texts = _best_upright(rotated_gray)
            texts.extend(more_texts)
            if mrz:
                return mrz, "\n".join(t for t in texts if t)

        # Last resort: original image, unconstrained layout.
        text = pytesseract.image_to_string(Image.open(io.BytesIO(image)))
        texts.append(text)
        mrz = find_mrz(text)
        return mrz, "\n".join(t for t in texts if t)

    def extract(self, image: bytes, document_type: str) -> OcrResult:
        mrz, text = self._read_mrz(image)
        if mrz:
            fields = parse_mrz(mrz)
            fields["document_type"] = document_type
            # Read-quality confidence follows the lenient check evaluation:
            # a single corrected OCR slip still reflects a good read.
            lenient = fields.get("checks_lenient", fields["checks_passed"])
            return OcrResult(
                fields=fields,
                raw_text=text,
                confidence=0.95 if lenient else 0.4,
                provider=self.name,
            )
        return OcrResult(fields={}, raw_text=text, confidence=0.0, provider=self.name)

    @staticmethod
    def _moire_signals(image: bytes) -> dict[str, float]:
        """Screen-recapture (moiré) detection via FFT.

        Photographing a screen leaves strong periodic high-frequency peaks
        (the pixel grid); an original document photograph is spectrally
        smoother. Returns ``moire_score`` in [0,1] — higher = cleaner.
        """
        import numpy as np

        engine = _CvEngine.instance()
        try:
            img = engine.decode(image)
        except ValueError:
            return {"moire_peaks": 0, "moire_score": 0.5}
        gray = engine.cv2.cvtColor(img, engine.cv2.COLOR_BGR2GRAY)
        gray = engine.cv2.resize(gray, (512, 512)).astype(np.float32)

        spectrum = np.log1p(np.abs(np.fft.fftshift(np.fft.fft2(gray))))
        h = spectrum.shape[0]
        y, x = np.ogrid[:h, :h]
        center = h // 2
        radius = np.sqrt((x - center) ** 2 + (y - center) ** 2)
        # Periodic screen grids live in the mid/high frequency ring.
        ring = spectrum[(radius > h * 0.12) & (radius < h * 0.45)]
        if ring.size == 0:
            return {"moire_peaks": 0, "moire_score": 0.5}
        mean, std = float(ring.mean()), float(ring.std()) or 1.0
        peaks = float((ring > mean + 5.5 * std).sum())
        # Empirical: a clean capture has < ~40 strong periodic peaks.
        suspicion = _clamp(peaks / 40.0)
        return {"moire_peaks": int(peaks), "moire_score": round(1.0 - suspicion, 4)}

    @staticmethod
    def _viz_signals(ocr: OcrResult) -> dict[str, bool]:
        """MRZ / visual-inspection-zone cross-check.

        The MRZ is trivial to forge with valid check digits; the same data
        must also appear in the printed zone (names, document number).
        Missing raw text (single-side capture that already carried the MRZ)
        is not penalised.
        """
        raw = (ocr.raw_text or "").upper()
        if not raw or not ocr.fields.get("checks_passed"):
            return {}
        surname = (ocr.fields.get("last_name") or "").upper().strip()
        doc_number = (ocr.fields.get("document_number") or "").upper().strip()
        signals: dict[str, bool] = {}
        if surname:
            signals["viz_surname_present"] = surname in raw
        if doc_number:
            signals["viz_doc_number_present"] = doc_number in raw
        return signals

    def _ela_signals(self, image: bytes) -> dict[str, float]:
        """Error Level Analysis: high residual on a re-saved JPEG can reveal editing.

        Returns a low score (0..1) when the image is very likely a re-saved or
        screen-captured composite, and a high score when it looks like an original.
        """
        from PIL import Image

        try:
            original = Image.open(io.BytesIO(image))
        except Exception:
            return {"ela_mean": 0.0, "ela_score": 0.5}

        if original.format != "JPEG":
            # ELA is only meaningful for JPEG originals.
            return {"ela_mean": 0.0, "ela_score": 0.5}

        import numpy as np

        # Re-save at a fixed quality and measure the per-pixel difference.
        resaved = io.BytesIO()
        original.save(resaved, format="JPEG", quality=90)
        resaved.seek(0)
        resaved_img = Image.open(resaved).convert("RGB")
        original_rgb = original.convert("RGB")

        original_arr = np.array(original_rgb, dtype=np.float32)
        resaved_arr = np.array(resaved_img, dtype=np.float32)
        diff = np.abs(original_arr - resaved_arr)
        ela_mean = float(np.mean(diff))

        # Empirical: very clean originals sit below ~2; heavy re-saves/screenshots
        # can climb to 20+. Anything above 8 is treated as suspicious.
        suspicious = max(0.0, min(1.0, (ela_mean - 2.0) / 8.0))
        return {"ela_mean": round(ela_mean, 2), "ela_score": round(1.0 - suspicious, 4)}

    def check_authenticity(self, image: bytes, ocr: OcrResult) -> DocumentAuthenticityResult:
        engine = _CvEngine.instance()
        img, _ = self._preprocess(image)
        sharpness = engine.sharpness(img)
        _, faces = engine.detect_faces_any_orientation(img)
        mrz_found = bool(ocr.fields) and ocr.fields.get("mrz_side", -1) >= 0
        mrz_ok = bool(ocr.fields.get("checks_passed"))
        ela = self._ela_signals(image)
        moire = self._moire_signals(image)
        viz = self._viz_signals(ocr)
        # VIZ cross-check only helps when the reference text was searchable.
        viz_score = (sum(viz.values()) / len(viz)) if viz else 0.5

        # Graded MRZ evidence: strict pass = 1.0 per check, single-OCR-error
        # correction = 0.7, failure = 0 — the checksum noise of laminated-card
        # photography must not zero the evidence of a genuine document.
        checks_score = float(ocr.fields.get("checks_score") or (1.0 if mrz_ok else 0.0))
        checks_lenient = bool(ocr.fields.get("checks_lenient", mrz_ok))

        signals: dict[str, Any] = {
            "sharpness": round(sharpness, 2),
            "portrait_detected": bool(len(faces) > 0),
            "mrz_checks_passed": mrz_ok,
            "mrz_checks_lenient": checks_lenient,
            "mrz_checks_score": round(checks_score, 4),
            "mrz_checks": ocr.fields.get("checks"),
            "mrz_checks_detail": ocr.fields.get("checks_detail"),
            **viz,
            **ela,
            **moire,
        }
        # Weighted, explainable evidence — MRZ check digits alone never
        # suffice: they are computable by a forger, so the printed zone and
        # screen/capture signals must corroborate.
        mrz_credit = 0.40 * checks_score
        corroboration = (
            (0.20 if len(faces) > 0 else 0.0)
            + 0.15 * viz_score
            + 0.15 * ela["ela_score"]
            + 0.10 * moire["moire_score"]
        )
        if mrz_found:
            confidence = mrz_credit + corroboration
        else:
            # No MRZ read (glare, blur, or a document type without one — e.g.
            # driving licence). Before, the ceiling was 0.525 < 0.6: genuine
            # documents could NEVER pass, whatever their quality. The
            # corroborating signals are rescaled to a 0.75 ceiling instead:
            # a clean genuine capture passes, a weak one still fails.
            confidence = corroboration * (0.75 / 0.60)
        # A parsed MRZ where NOT ONE check digit validates — even with OCR
        # correction — is a red flag (hand-typed fake): it caps the score.
        # Partial validation is absorbed by the graded credit above instead
        # of the former hard cap that rejected genuine noisy reads.
        if mrz_found and checks_score == 0.0:
            confidence = min(confidence, 0.4)
        # A strong moiré pattern caps the score: likely a photo of a screen.
        if moire["moire_peaks"] >= 40:
            confidence = min(confidence, 0.45)
        confidence = round(_clamp(confidence), 4)
        return DocumentAuthenticityResult(
            authentic=confidence >= 0.6,
            confidence=confidence,
            signals=signals,
            provider=self.name,
        )
