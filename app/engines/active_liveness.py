"""Active liveness: a random head-movement challenge checked on face geometry.

Why active: the passive anti-spoof model scores a single still and proved
unreliable in the field (same selfie 0.025 or 0.96 depending on the crop,
genuine users with darker skin or side lighting scored as spoof). A random
sequence of movements is far less sensitive to skin tone and lighting — it
only needs the face landmarks — and a printed photo, a screen or a
pre-recorded video cannot follow an order drawn at capture time.

Mirror-safe by design: front cameras may or may not mirror frames, so no
step depends on left/right. Steps use pitch (up/down), a head turn to
either side and the distance to the camera — all invariant under a
horizontal flip.

Every measure is RELATIVE to the person's own frontal baseline frame, so
individual face geometry does not matter. Thresholds are settings so they
can be recalibrated from the per-step measures stored with each result.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Any, Sequence

from app.core.config import settings

STEPS: tuple[str, ...] = ("TURN", "UP", "DOWN", "CLOSER")
CHALLENGE_LENGTH = 3
INTERNAL_KEY = "ACTIVE_LIVENESS_CHALLENGE"


def new_challenge(rng: secrets.SystemRandom | None = None) -> list[str]:
    """Random ordered subset of the steps (24 possible sequences)."""
    rng = rng or secrets.SystemRandom()
    return rng.sample(list(STEPS), CHALLENGE_LENGTH)


@dataclass(frozen=True)
class Pose:
    yaw: float  # nose offset from the eye midpoint, in inter-eye distances
    pitch: float  # nose depth between the eye line (0) and the mouth line (1)
    size: float  # face box width / image width

    def as_dict(self) -> dict[str, float]:
        return {"yaw": round(self.yaw, 4), "pitch": round(self.pitch, 4), "size": round(self.size, 4)}


def pose_from_face(face: Sequence[float], image_width: int) -> Pose | None:
    """Pose proxies from a YuNet row:
    [x, y, w, h, re_x, re_y, le_x, le_y, nose_x, nose_y, rm_x, rm_y, lm_x, lm_y, score].
    """
    if face is None or len(face) < 14 or image_width <= 0:
        return None
    w = float(face[2])
    re_x, re_y, le_x, le_y = (float(v) for v in face[4:8])
    nose_x, nose_y = float(face[8]), float(face[9])
    mouth_y = (float(face[11]) + float(face[13])) / 2.0
    eye_mid_x, eye_mid_y = (re_x + le_x) / 2.0, (re_y + le_y) / 2.0
    eye_dist = ((re_x - le_x) ** 2 + (re_y - le_y) ** 2) ** 0.5
    vertical = mouth_y - eye_mid_y
    if eye_dist <= 1e-6 or abs(vertical) <= 1e-6:
        return None
    return Pose(
        yaw=(nose_x - eye_mid_x) / eye_dist,
        pitch=(nose_y - eye_mid_y) / vertical,
        size=w / float(image_width),
    )


def _step_measure(step: str, baseline: Pose, pose: Pose) -> float:
    """Signed progress toward the step, positive = in the requested direction."""
    if step == "TURN":
        return abs(pose.yaw - baseline.yaw)
    if step == "UP":
        # Chin up: the nose tip projects toward the eye line.
        return baseline.pitch - pose.pitch
    if step == "DOWN":
        return pose.pitch - baseline.pitch
    if step == "CLOSER":
        return pose.size / baseline.size - 1.0 if baseline.size > 0 else 0.0
    raise ValueError(f"unknown step {step}")


def _step_threshold(step: str) -> float:
    return {
        "TURN": settings.active_liveness_turn_min,
        "UP": settings.active_liveness_pitch_min,
        "DOWN": settings.active_liveness_pitch_down_min,
        "CLOSER": settings.active_liveness_closer_min,
    }[step]


def evaluate(
    steps: Sequence[str],
    baseline: Pose,
    poses_by_step: dict[int, list[Pose]],
) -> dict[str, Any]:
    """Each step must be reached within ITS OWN frame group: the order drawn
    at capture time is what a replayed photo or video cannot follow."""
    results = []
    for index, step in enumerate(steps):
        measures = [_step_measure(step, baseline, pose) for pose in poses_by_step.get(index, [])]
        best = max(measures) if measures else None
        threshold = _step_threshold(step)
        results.append(
            {
                "step": step,
                "frames": len(measures),
                "best": round(best, 4) if best is not None else None,
                "threshold": threshold,
                "passed": best is not None and best >= threshold,
            }
        )
    return {"passed": all(r["passed"] for r in results), "steps": results}
